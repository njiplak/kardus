package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/distribution/reference"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

const (
	labelSnapshot     = "dev.ilzam.kardus.snapshot"
	labelSnapshotBox  = "dev.ilzam.kardus.snapshot_box"
	labelSnapshotName = "dev.ilzam.kardus.snapshot_name"
)

func snapshotImageRef(boxID, snapName string) string {
	return "localhost/kardus-snap-" + hashOf(boxID) + ":" + snapName
}

func snapshotDir(snapRoot, boxID, snapName string) string {
	return filepath.Join(snapRoot, boxID, snapName)
}

// Snapshot saves the box rootfs (via "podman commit" — zero secrets since /run/kardus is
// tmpfs) and exports the /workspace volume to snapRoot/<id>/<snap>/workspace.tar.
func (p *Podman) Snapshot(ctx context.Context, id, snapName, snapRoot string) (protocol.SnapshotRecord, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return protocol.SnapshotRecord{}, err
	}
	if err := spec.ValidateName("snapshot", snapName); err != nil {
		return protocol.SnapshotRecord{}, err
	}
	if _, found, err := p.Inspect(ctx, id); err != nil {
		return protocol.SnapshotRecord{}, err
	} else if !found {
		return protocol.SnapshotRecord{}, spec.UsageError(fmt.Sprintf("box %s does not exist", id), nil)
	}

	imgRef := snapshotImageRef(id, snapName)
	createdAt := p.now().UTC().Format(time.RFC3339)

	commitArgs := []string{
		"commit",
		"--change", "LABEL " + labelSnapshot + "=true",
		"--change", "LABEL " + labelSnapshotBox + "=" + id,
		"--change", "LABEL " + labelSnapshotName + "=" + snapName,
		"--change", "LABEL " + spec.LabelCreatedAt + "=" + createdAt,
		id,
		imgRef,
	}
	if _, err := p.run(ctx, commitArgs...); err != nil {
		return protocol.SnapshotRecord{}, spec.PrerequisiteError(fmt.Sprintf("commit snapshot %s of %s", snapName, id), err)
	}

	dir := snapshotDir(snapRoot, id, snapName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return protocol.SnapshotRecord{}, fmt.Errorf("create snapshot directory: %w", err)
	}
	volTar := filepath.Join(dir, "workspace.tar")
	if _, err := p.run(ctx, "volume", "export", volumeFor(id), "--output", volTar); err != nil {
		return protocol.SnapshotRecord{}, spec.PrerequisiteError(fmt.Sprintf("export /workspace volume for snapshot %s", snapName), err)
	}
	_ = os.Chmod(volTar, 0o600)

	rec := protocol.SnapshotRecord{
		SnapshotID: imgRef,
		Name:       snapName,
		CreatedAt:  createdAt,
		Driver:     "commit",
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return protocol.SnapshotRecord{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), append(raw, '\n'), 0o600); err != nil {
		return protocol.SnapshotRecord{}, fmt.Errorf("write snapshot metadata: %w", err)
	}
	return rec, nil
}

// ListSnapshots returns all snapshots recorded for box id, sorted by creation time.
func (p *Podman) ListSnapshots(ctx context.Context, id, snapRoot string) ([]protocol.SnapshotRecord, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return nil, err
	}
	boxDir := filepath.Join(snapRoot, id)
	entries, err := os.ReadDir(boxDir)
	if errors.Is(err, os.ErrNotExist) {
		return []protocol.SnapshotRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var out []protocol.SnapshotRecord
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		metaPath := filepath.Join(boxDir, e.Name(), "meta.json")
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var rec protocol.SnapshotRecord
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		if ok, err := p.exists(ctx, "image", rec.SnapshotID); err == nil && ok {
			out = append(out, rec)
		}
	}
	slices.SortFunc(out, func(a, b protocol.SnapshotRecord) int {
		if a.CreatedAt != b.CreatedAt {
			return strings.Compare(a.CreatedAt, b.CreatedAt)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// Rollback restores box id's filesystem and /workspace volume from snapName, preserving
// all mandatory hardening controls and namespace firewall rules.
func (p *Podman) Rollback(ctx context.Context, id, snapName, snapRoot string, createReq protocol.BoxCreateParams) (protocol.StatusResult, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return protocol.StatusResult{}, err
	}
	if err := spec.ValidateName("snapshot", snapName); err != nil {
		return protocol.StatusResult{}, err
	}
	imgRef := snapshotImageRef(id, snapName)
	if ok, err := p.exists(ctx, "image", imgRef); err != nil {
		return protocol.StatusResult{}, err
	} else if !ok {
		return protocol.StatusResult{}, spec.UsageError(fmt.Sprintf("snapshot %q not found for box %s", snapName, id), nil)
	}
	volTar := filepath.Join(snapshotDir(snapRoot, id, snapName), "workspace.tar")
	if _, err := os.Stat(volTar); err != nil {
		return protocol.StatusResult{}, spec.UsageError(fmt.Sprintf("snapshot %q workspace archive is missing", snapName), err)
	}

	info, err := p.info(ctx)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	skip, _, err := missingControllers(info.Host.CgroupControllers, createReq.AllowUnlimited)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	boxLim, err := boxLimits(createReq)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	shm, err := parseBytes("shm_size", createReq.ShmSize)
	if err != nil {
		return protocol.StatusResult{}, err
	}

	// Stop and remove only the main container; recreate the /workspace volume cleanly.
	_, _ = p.run(ctx, "stop", "--ignore", "--time", "10", id)
	if _, err := p.run(ctx, "rm", "--force", "--ignore", "--time", "10", id); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("remove container before rollback", err)
	}

	labels := identityLabels(createReq, p.now())
	labels[spec.LabelImageDigest] = imgRef
	volName, netName := volumeFor(id), networkFor(id)
	if _, err := p.run(ctx, "volume", "rm", "--force", volName); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("reset /workspace volume before rollback", err)
	}
	if _, err := p.run(ctx, append(append([]string{"volume", "create"}, labelArgs(labels)...), volName)...); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("recreate /workspace volume during rollback", err)
	}
	if _, err := p.run(ctx, "volume", "import", volName, volTar); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("restore /workspace volume from snapshot", err)
	}

	svcNames := make([]string, 0, len(createReq.Services))
	for n := range createReq.Services {
		svcNames = append(svcNames, n)
	}
	slices.Sort(svcNames)
	workdir := createReq.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	args, err := mainCreateArgs(mainCreate{
		Name: id, Hostname: createReq.Box, Image: imgRef, Network: netName, Volume: volName,
		Workdir: workdir, ShmBytes: shm, GPUs: createReq.GPUs, Ports: createReq.Ports,
		Limits: boxLim, Labels: labels, Skip: skip,
		AgentBinary:  p.SelfPath,
		Restricted:   createReq.Network.Mode == spec.NetworkRestricted,
		ServiceNames: svcNames,
	})
	if err != nil {
		return protocol.StatusResult{}, err
	}
	if _, err := p.run(ctx, args...); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("recreate box container from snapshot", err)
	}
	return p.Start(ctx, id, createReq.Network)
}

// Clone creates a new box targetBox from sourceID (or one of its saved snapshots) with
// zero secrets, its own dedicated network and /workspace volume, and starts it.
func (p *Podman) Clone(ctx context.Context, sourceID, snapName, targetBox, snapRoot string, sourceCreate protocol.BoxCreateParams) (protocol.BoxCloneResult, error) {
	if err := protocol.ValidateBoxID(sourceID); err != nil {
		return protocol.BoxCloneResult{}, err
	}
	if err := spec.ValidateName("box", targetBox); err != nil {
		return protocol.BoxCloneResult{}, err
	}
	targetHash := spec.DeriveHash(sourceCreate.Scope, sourceCreate.Owner, sourceCreate.ProjectID, targetBox)
	targetID := spec.ContainerName(targetHash)
	if targetID == sourceID {
		return protocol.BoxCloneResult{}, spec.UsageError("target box name matches the source box", nil)
	}

	var imgRef, volTar string
	var cleanupTemp func()
	if snapName != "" {
		if err := spec.ValidateName("snapshot", snapName); err != nil {
			return protocol.BoxCloneResult{}, err
		}
		imgRef = snapshotImageRef(sourceID, snapName)
		if ok, err := p.exists(ctx, "image", imgRef); err != nil {
			return protocol.BoxCloneResult{}, err
		} else if !ok {
			return protocol.BoxCloneResult{}, spec.UsageError(fmt.Sprintf("snapshot %q not found for box %s", snapName, sourceID), nil)
		}
		volTar = filepath.Join(snapshotDir(snapRoot, sourceID, snapName), "workspace.tar")
		if _, err := os.Stat(volTar); err != nil {
			return protocol.BoxCloneResult{}, spec.UsageError(fmt.Sprintf("snapshot %q workspace archive is missing", snapName), err)
		}
	} else {
		imgRef = "localhost/kardus-clone-tmp-" + targetHash + ":latest"
		if _, err := p.run(ctx, "commit", sourceID, imgRef); err != nil {
			return protocol.BoxCloneResult{}, spec.PrerequisiteError("commit source box for clone", err)
		}
		tmpDir, err := os.MkdirTemp("", "kardus-clone-*")
		if err != nil {
			_, _ = p.run(context.WithoutCancel(ctx), "rmi", "--force", imgRef)
			return protocol.BoxCloneResult{}, err
		}
		volTar = filepath.Join(tmpDir, "workspace.tar")
		if _, err := p.run(ctx, "volume", "export", volumeFor(sourceID), "--output", volTar); err != nil {
			_ = os.RemoveAll(tmpDir)
			_, _ = p.run(context.WithoutCancel(ctx), "rmi", "--force", imgRef)
			return protocol.BoxCloneResult{}, spec.PrerequisiteError("export source /workspace volume for clone", err)
		}
		cleanupTemp = func() {
			_ = os.RemoveAll(tmpDir)
		}
	}
	if cleanupTemp != nil {
		defer cleanupTemp()
	}

	targetReq := sourceCreate
	targetReq.Box = targetBox
	targetReq.Image = imgRef

	created, err := p.Create(ctx, targetReq)
	if err != nil {
		return protocol.BoxCloneResult{}, err
	}
	if _, err := p.run(ctx, "volume", "import", created.Volume, volTar); err != nil {
		_ = p.Remove(context.WithoutCancel(ctx), created.ID, true)
		return protocol.BoxCloneResult{}, spec.PrerequisiteError("populate cloned /workspace volume", err)
	}
	started, err := p.Start(ctx, created.ID, targetReq.Network)
	if err != nil {
		return protocol.BoxCloneResult{}, err
	}
	return protocol.BoxCloneResult(started), nil
}

// ListProcesses returns the command names running inside container id via "podman top".
func (p *Podman) ListProcesses(ctx context.Context, id string) ([]string, error) {
	out, err := p.run(ctx, "top", id, "-eo", "comm")
	if err != nil {
		return nil, err
	}
	var procs []string
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i, line := range lines {
		l := strings.TrimSpace(line)
		if l == "" || (i == 0 && strings.EqualFold(l, "COMMAND")) {
			continue
		}
		procs = append(procs, l)
	}
	return procs, nil
}

// TmuxClientCount returns the number of tmux clients currently attached inside box id.
func (p *Podman) TmuxClientCount(ctx context.Context, id string) (int, error) {
	out, err := p.run(ctx, "exec", "--user", "0", id, "tmux", "list-clients")
	if err != nil {
		var ce *CommandError
		if errors.As(err, &ce) {
			// Exit 1 means no tmux server or tmux is not installed: zero clients attached.
			return 0, nil
		}
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count, nil
}

// PullImage pre-warms a template OCI image in local Podman storage.
func (p *Podman) PullImage(ctx context.Context, ref string) error {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return spec.UsageError(fmt.Sprintf("invalid container image %q", ref), err)
	}
	full := reference.TagNameOnly(named).String()
	_, err = p.run(ctx, "pull", "--quiet", full)
	return err
}
