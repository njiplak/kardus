package runtime

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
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

	// cloneImagePrefix names the private image that kardus clone commits from a box.
	cloneImagePrefix = "localhost/kardus-clone-tmp-"
)

// imageIDPattern matches a full podman image ID without the "sha256:" prefix.
var imageIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func snapshotImageRef(boxID, snapName string) string {
	return "localhost/kardus-snap-" + hashOf(boxID) + ":" + snapName
}

func snapshotDir(snapRoot, boxID, snapName string) string {
	return filepath.Join(snapRoot, boxID, snapName)
}

// Snapshot saves the box rootfs (via "podman commit" — zero secrets since /run/kardus is
// tmpfs) and exports the /workspace volume to snapRoot/<id>/<snap>/workspace.tar. It refuses
// to replace an existing snapshot unless force is set, and refuses a workspace that
// "podman volume import" could not restore later.
func (p *Podman) Snapshot(ctx context.Context, id, snapName, snapRoot string, force bool) (protocol.SnapshotRecord, error) {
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
	var oldImage string
	if ok, err := p.exists(ctx, "image", imgRef); err != nil {
		return protocol.SnapshotRecord{}, err
	} else if ok && !force {
		return protocol.SnapshotRecord{}, spec.UsageError(fmt.Sprintf("snapshot %q already exists for box %s; pass --force to replace it", snapName, id), nil).
			WithReason(spec.ReasonSnapshotExists, "pass --force to replace it, or choose another name")
	} else if ok {
		if _, oldImage, err = p.resolveImage(ctx, imgRef); err != nil {
			return protocol.SnapshotRecord{}, err
		}
	}
	createdAt := p.now().UTC().Format(time.RFC3339)

	// Export and check /workspace before the commit, so a failed check keeps any older
	// snapshot of the same name intact.
	dir := snapshotDir(snapRoot, id, snapName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return protocol.SnapshotRecord{}, fmt.Errorf("create snapshot directory: %w", err)
	}
	volTar := filepath.Join(dir, "workspace.tar")
	newTar := volTar + ".new"
	if _, err := p.run(ctx, "volume", "export", volumeFor(id), "--output", newTar); err != nil {
		_ = os.Remove(newTar)
		return protocol.SnapshotRecord{}, spec.PrerequisiteError(fmt.Sprintf("export /workspace volume for snapshot %s", snapName), err)
	}
	_ = os.Chmod(newTar, 0o600)
	if err := checkRestorable(newTar); err != nil {
		_ = os.Remove(newTar)
		_ = os.Remove(dir) // succeeds only when empty, so an older snapshot is kept
		return protocol.SnapshotRecord{}, err
	}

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
		_ = os.Remove(newTar)
		return protocol.SnapshotRecord{}, spec.PrerequisiteError(fmt.Sprintf("commit snapshot %s of %s", snapName, id), err)
	}
	if err := os.Rename(newTar, volTar); err != nil {
		return protocol.SnapshotRecord{}, fmt.Errorf("save snapshot workspace archive: %w", err)
	}
	if oldImage != "" {
		// The commit moved the tag, so the replaced image is now dangling. podman refuses
		// to remove it while a container (a rolled-back box or a clone) still uses it.
		_, _ = p.run(ctx, "rmi", oldImage)
	}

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

// RemoveSnapshot deletes snapshot snapName of box id: its image name and its saved
// /workspace archive. podman refuses to remove an image that a container still runs from
// (the box after a rollback, or a clone), so then only the name goes, and Remove or
// Rollback frees the image once that container is gone.
func (p *Podman) RemoveSnapshot(ctx context.Context, id, snapName, snapRoot string) (protocol.BoxSnapshotRemoveResult, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return protocol.BoxSnapshotRemoveResult{}, err
	}
	if err := spec.ValidateName("snapshot", snapName); err != nil {
		return protocol.BoxSnapshotRemoveResult{}, err
	}
	imgRef := snapshotImageRef(id, snapName)
	dir := snapshotDir(snapRoot, id, snapName)
	imgFound, err := p.exists(ctx, "image", imgRef)
	if err != nil {
		return protocol.BoxSnapshotRemoveResult{}, err
	}
	if _, err := os.Stat(dir); !imgFound && errors.Is(err, os.ErrNotExist) {
		return protocol.BoxSnapshotRemoveResult{}, snapshotNotFound(snapName, id)
	}
	res := protocol.BoxSnapshotRemoveResult{Name: snapName}
	if imgFound {
		if _, rmiErr := p.run(ctx, "rmi", imgRef); rmiErr != nil {
			if _, err := p.run(ctx, "untag", imgRef); err != nil {
				return protocol.BoxSnapshotRemoveResult{}, spec.PrerequisiteError(fmt.Sprintf("remove snapshot image %s", imgRef), errors.Join(rmiErr, err))
			}
			res.ImageInUse = true
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return protocol.BoxSnapshotRemoveResult{}, fmt.Errorf("remove snapshot directory: %w", err)
	}
	_ = os.Remove(filepath.Join(snapRoot, id)) // succeeds only when no snapshot is left
	return res, nil
}

// RemoveSnapshots deletes every snapshot saved for box id (kardus rm --snapshots).
func (p *Podman) RemoveSnapshots(ctx context.Context, id, snapRoot string) ([]string, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return nil, err
	}
	boxDir := filepath.Join(snapRoot, id)
	entries, err := os.ReadDir(boxDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		if !e.IsDir() || spec.ValidateName("snapshot", e.Name()) != nil {
			continue
		}
		if _, err := p.RemoveSnapshot(ctx, id, e.Name(), snapRoot); err != nil {
			return removed, err
		}
		removed = append(removed, e.Name())
	}
	if err := os.RemoveAll(boxDir); err != nil {
		return removed, fmt.Errorf("remove snapshot directory: %w", err)
	}
	return removed, nil
}

func snapshotNotFound(snapName, id string) error {
	return spec.UsageError(fmt.Sprintf("snapshot %q not found for box %s", snapName, id), nil).
		WithReason(spec.ReasonSnapshotNotFound, "list snapshots with: kardus snap ls <box>")
}

// containerImage returns the image ID and the image name that container name runs from.
func (p *Podman) containerImage(ctx context.Context, name string) (id, ref string) {
	out, err := p.run(ctx, "container", "inspect", "--format", "{{.Image}}\t{{.ImageName}}", name)
	if err != nil {
		return "", ""
	}
	id, ref, _ = strings.Cut(strings.TrimSpace(string(out)), "\t")
	return id, ref
}

// releaseImage removes the image of a box container that is gone, when only Kardus
// needs it: the private image of a clone, or a snapshot image whose name kardus snap rm
// removed. podman keeps an image that another container still uses, so errors are ignored.
func (p *Podman) releaseImage(ctx context.Context, id, ref string) {
	if strings.HasPrefix(ref, cloneImagePrefix) {
		_, _ = p.run(ctx, "rmi", ref)
		return
	}
	if !strings.HasPrefix(id, "sha256:") && !imageIDPattern.MatchString(id) {
		return
	}
	out, err := p.run(ctx, "image", "inspect", "--format", "{{len .RepoTags}} {{index .Labels \""+labelSnapshot+"\"}}", id)
	if err == nil && strings.TrimSpace(string(out)) == "0 true" {
		_, _ = p.run(ctx, "rmi", id)
	}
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
		return protocol.StatusResult{}, snapshotNotFound(snapName, id)
	}
	_, imgDigest, err := p.resolveImage(ctx, imgRef)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	volTar := filepath.Join(snapshotDir(snapRoot, id, snapName), "workspace.tar")
	if _, err := os.Stat(volTar); err != nil {
		return protocol.StatusResult{}, spec.UsageError(fmt.Sprintf("snapshot %q workspace archive is missing", snapName), err)
	}
	// Snapshots saved before this check existed can still hold links that import rejects.
	if err := checkRestorable(volTar); err != nil {
		return protocol.StatusResult{}, err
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

	labels := identityLabels(createReq, p.now())
	labels[spec.LabelImageDigest] = imgDigest
	volName, netName := volumeFor(id), networkFor(id)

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

	// Stop and remove only the main container; recreate the /workspace volume cleanly.
	oldImage, oldRef := p.containerImage(ctx, id)
	_, _ = p.run(ctx, "stop", "--ignore", "--time", "10", id)
	if _, err := p.run(ctx, "rm", "--force", "--ignore", "--volumes", "--time", "10", id); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("remove container before rollback", err)
	}
	restoreErr := p.restoreVolume(ctx, volName, volTar, labels)
	// Recreate the container even after a failed restore, so the box stays visible and
	// kardus snap rollback or kardus rm can act on it again.
	if _, err := p.run(ctx, args...); err != nil {
		return protocol.StatusResult{}, spec.PrerequisiteError("recreate box container from snapshot", errors.Join(restoreErr, err))
	}
	// A snapshot image still has its name, so this frees only an image nothing else needs.
	p.releaseImage(ctx, oldImage, oldRef)
	if restoreErr != nil {
		return protocol.StatusResult{}, restoreErr
	}
	return p.Start(ctx, id, createReq.Network)
}

func (p *Podman) restoreVolume(ctx context.Context, volName, volTar string, labels map[string]string) error {
	const hint = "; the box was recreated with an incomplete /workspace, fix the cause and run kardus snap rollback again"
	if _, err := p.run(ctx, "volume", "rm", "--force", volName); err != nil {
		return spec.PrerequisiteError("reset /workspace volume before rollback", err)
	}
	if _, err := p.run(ctx, append(append([]string{"volume", "create"}, labelArgs(labels)...), volName)...); err != nil {
		return spec.PrerequisiteError("recreate /workspace volume during rollback"+hint, err)
	}
	if _, err := p.run(ctx, "volume", "import", volName, volTar); err != nil {
		return spec.PrerequisiteError("restore /workspace volume from snapshot"+hint, err)
	}
	return nil
}

// checkRestorable applies the link rules of "podman volume import" (containers/storage
// pkg/archive) to a /workspace archive: a symlink target is joined to the link's own
// directory and a hard link target to the root, and both must stay inside the root.
// Import would fail halfway on such an entry, after rollback already removed the box.
func checkRestorable(tarPath string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return fmt.Errorf("open snapshot workspace archive: %w", err)
	}
	defer f.Close()
	const root = "/workspace"
	inside := func(p string) bool { return p == root || strings.HasPrefix(p, root+"/") }
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read snapshot workspace archive: %w", err)
		}
		name := path.Join(root, hdr.Name)
		var target string
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			target = path.Join(path.Dir(name), hdr.Linkname)
		case tar.TypeLink:
			target = path.Join(root, hdr.Linkname)
		default:
			continue
		}
		if !inside(name) || !inside(target) {
			return spec.UsageError(fmt.Sprintf("/workspace link %q -> %q points outside /workspace and podman cannot restore it; remove or fix the link and retry", strings.TrimPrefix(hdr.Name, "./"), hdr.Linkname), nil)
		}
	}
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
			return protocol.BoxCloneResult{}, snapshotNotFound(snapName, sourceID)
		}
		volTar = filepath.Join(snapshotDir(snapRoot, sourceID, snapName), "workspace.tar")
		if _, err := os.Stat(volTar); err != nil {
			return protocol.BoxCloneResult{}, spec.UsageError(fmt.Sprintf("snapshot %q workspace archive is missing", snapName), err)
		}
	} else {
		imgRef = cloneImagePrefix + targetHash + ":latest"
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
	// "comm" is a podman descriptor: podman reads /proc itself instead of running ps in
	// the box, so the listing works without procps and does not include ps itself.
	out, err := p.run(ctx, "top", id, "comm")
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
