package runtime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPodmanSnapshotRollbackAndClone(t *testing.T) {
	ctx := context.Background()
	r := newRunner()
	drv := newDriver(r)
	snapRoot := t.TempDir()

	p := baseParams()
	p.Services = nil
	res, err := drv.Create(ctx, p)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := drv.Start(ctx, res.ID, p.Network); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Snapshot commits container image + exports /workspace volume.
	snap, err := drv.Snapshot(ctx, res.ID, "before-refactor", snapRoot)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Driver != "commit" || snap.Name != "before-refactor" {
		t.Fatalf("snap = %+v", snap)
	}
	if len(r.find("commit")) != 1 || len(r.find("volume", "export")) != 1 {
		t.Fatalf("expected commit and volume export, calls: %v", r.calls)
	}

	// Seed the fake exported tar file and image presence so Rollback and Clone proceed.
	volTar := filepath.Join(snapRoot, res.ID, "before-refactor", "workspace.tar")
	if err := os.WriteFile(volTar, []byte("tar"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Rollback recreates the container from the snapshot image with hardening + firewall.
	r.calls = nil
	r.containers[res.ID] = "running"
	// Make image exists return 0 for local snapshot images by hooking runner.
	imgRunner := &snapRunner{recordingRunner: r, images: map[string]bool{snap.SnapshotID: true}}
	drv.Runner = imgRunner

	list, err := drv.ListSnapshots(ctx, res.ID, snapRoot)
	if err != nil || len(list) != 1 || list[0].Name != "before-refactor" {
		t.Fatalf("ListSnapshots = (%+v, %v)", list, err)
	}

	if _, err := drv.Rollback(ctx, res.ID, "before-refactor", snapRoot, p); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	creates := r.find("create")
	if len(creates) != 1 || !slices.Contains(creates[0], snap.SnapshotID) {
		t.Fatalf("Rollback did not recreate from snapshot image: %v", creates)
	}
	assertHardened(t, "rollback box", creates[0])
	if len(r.find("volume", "import")) != 1 || len(r.find("unshare")) != 1 {
		t.Fatalf("Rollback missing volume import or firewall install: %v", r.calls)
	}

	// Clone from snapshot creates a new box with zero podman pulls on local snapshot image.
	r.calls = nil
	cloned, err := drv.Clone(ctx, res.ID, "before-refactor", "try2", snapRoot, p)
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if cloned.ID == res.ID || cloned.Status != "running" {
		t.Fatalf("Clone result = %+v", cloned)
	}
	if len(r.find("pull")) != 0 {
		t.Fatalf("Clone tried to pull local snapshot image: %v", r.find("pull"))
	}
	if len(r.find("volume", "import")) != 1 || len(r.find("unshare")) != 1 {
		t.Fatalf("Clone missing volume import or firewall install: %v", r.calls)
	}
}

type snapRunner struct {
	*recordingRunner
	images map[string]bool
}

func (s *snapRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	if len(args) >= 3 && args[0] == "image" && args[1] == "exists" {
		if s.images[args[2]] {
			return nil, nil
		}
		return nil, &CommandError{Args: args, ExitCode: 1}
	}
	return s.recordingRunner.Run(ctx, stdin, args...)
}
