package runtime

import (
	"archive/tar"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/spec"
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
	r.images = map[string]bool{}
	snap, err := drv.Snapshot(ctx, res.ID, "before-refactor", snapRoot, false)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Driver != "commit" || snap.Name != "before-refactor" {
		t.Fatalf("snap = %+v", snap)
	}
	if len(r.find("commit")) != 1 || len(r.find("volume", "export")) != 1 {
		t.Fatalf("expected commit and volume export, calls: %v", r.calls)
	}

	volTar := filepath.Join(snapRoot, res.ID, "before-refactor", "workspace.tar")
	if _, err := os.Stat(volTar); err != nil {
		t.Fatalf("snapshot workspace archive: %v", err)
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
	wantDigestLabel := "--label=dev.ilzam.kardus.image_digest=sha256:" + "abababababababababababababababababababababababababababababababab"
	if !slices.Contains(creates[0], wantDigestLabel) {
		t.Fatalf("Rollback did not record sha256 image digest label %q: %v", wantDigestLabel, creates[0])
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

// A /workspace link that "podman volume import" rejects must fail snap create, and must
// fail rollback before anything is removed (bug_findings R1). An existing name needs force (R9).
func TestSnapshotRejectsUnrestorableLinksAndDuplicates(t *testing.T) {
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
	r.images = map[string]bool{}

	r.exportTar = tarOf([]*tar.Header{
		{Name: "./abs", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "./node_modules/.bin/x", Typeflag: tar.TypeSymlink, Linkname: "../x/bin.js"},
		{Name: "./up", Typeflag: tar.TypeSymlink, Linkname: "../../.."},
	})
	r.calls = nil
	if _, err := drv.Snapshot(ctx, res.ID, "bad", snapRoot, false); err == nil || !strings.Contains(err.Error(), `"up"`) {
		t.Fatalf("Snapshot with escaping link: err = %v", err)
	}
	if len(r.find("commit")) != 0 {
		t.Fatalf("Snapshot committed an image it cannot restore: %v", r.calls)
	}
	if _, err := os.Stat(filepath.Join(snapRoot, res.ID, "bad")); !os.IsNotExist(err) {
		t.Fatalf("failed snapshot left files behind: %v", err)
	}

	// Absolute and inside links are restorable, as podman accepts them.
	r.exportTar = tarOf([]*tar.Header{
		{Name: "./abs", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "./node_modules/.bin/x", Typeflag: tar.TypeSymlink, Linkname: "../x/bin.js"},
		{Name: "./hard", Typeflag: tar.TypeLink, Linkname: "./node_modules/x/bin.js"},
	})
	snap, err := drv.Snapshot(ctx, res.ID, "good", snapRoot, false)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	r.images[snap.SnapshotID] = true
	if _, err := drv.Snapshot(ctx, res.ID, "good", snapRoot, false); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("duplicate snapshot name: err = %v, want usage error", err)
	}
	r.calls = nil
	if _, err := drv.Snapshot(ctx, res.ID, "good", snapRoot, true); err != nil {
		t.Fatalf("Snapshot --force: %v", err)
	}
	// --force removes the replaced image by its ID, never by the tag that now names the new one.
	if rmis := r.find("rmi"); len(rmis) != 1 || !strings.HasPrefix(rmis[0][1], "sha256:") {
		t.Fatalf("Snapshot --force rmi calls = %v, want one by image ID", rmis)
	}

	// An older snapshot archive with an escaping link fails before rollback removes anything.
	volTar := filepath.Join(snapRoot, res.ID, "good", "workspace.tar")
	if err := os.WriteFile(volTar, tarOf([]*tar.Header{{Name: "./up", Typeflag: tar.TypeSymlink, Linkname: "../../.."}}), 0o600); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if _, err := drv.Rollback(ctx, res.ID, "good", snapRoot, p); err == nil {
		t.Fatal("Rollback of an unrestorable snapshot succeeded")
	}
	if len(r.find("rm")) != 0 || len(r.find("stop")) != 0 || len(r.find("volume", "rm")) != 0 {
		t.Fatalf("Rollback removed the box before the archive check: %v", r.calls)
	}
}

// A failed volume import still recreates the container, so the box stays visible.
func TestRollbackRecreatesContainerWhenImportFails(t *testing.T) {
	ctx := context.Background()
	r := newRunner()
	snapRoot := t.TempDir()
	p := baseParams()
	p.Services = nil
	drv := newDriver(r)
	res, err := drv.Create(ctx, p)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	r.images = map[string]bool{}
	snap, err := drv.Snapshot(ctx, res.ID, "s1", snapRoot, false)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	r.images[snap.SnapshotID] = true
	drv.Runner = &failImportRunner{r}
	r.calls = nil
	if _, err := drv.Rollback(ctx, res.ID, "s1", snapRoot, p); err == nil || !strings.Contains(err.Error(), "run kardus snap rollback again") {
		t.Fatalf("Rollback with failing import: err = %v", err)
	}
	if creates := r.find("create"); len(creates) != 1 || !slices.Contains(creates[0], snap.SnapshotID) {
		t.Fatalf("Rollback did not recreate the container after a failed import: %v", r.calls)
	}
}

type failImportRunner struct{ *recordingRunner }

func (f *failImportRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "volume" && args[1] == "import" {
		f.calls = append(f.calls, args)
		return nil, &CommandError{Args: args, ExitCode: 125, Stderr: "no space left on device"}
	}
	return f.recordingRunner.Run(ctx, stdin, args...)
}

// inUseRunner fails "podman rmi <name>" like podman does for an image that a container
// runs from, and reports dangling Kardus snapshot images for "image inspect".
type inUseRunner struct {
	*recordingRunner
	inUse    map[string]bool
	dangling map[string]bool
}

func (u *inUseRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	switch {
	case len(args) == 2 && args[0] == "rmi" && u.inUse[args[1]]:
		u.calls = append(u.calls, args)
		return nil, &CommandError{Args: args, ExitCode: 2, Stderr: "image is in use by a container"}
	case len(args) == 5 && args[0] == "container" && args[1] == "inspect" && args[3] == "{{.Image}}\t{{.ImageName}}":
		u.calls = append(u.calls, args)
		return []byte(strings.Repeat("cd", 32) + "\tlocalhost/kardus-snap-x:old\n"), nil
	case len(args) == 5 && args[0] == "image" && args[1] == "inspect" && u.dangling[args[4]]:
		u.calls = append(u.calls, args)
		return []byte("0 true\n"), nil
	}
	return u.recordingRunner.Run(ctx, stdin, args...)
}

func TestRemoveSnapshotKeepsImageInUseAndBoxRemovalFreesIt(t *testing.T) {
	ctx := context.Background()
	r := newRunner()
	drv := newDriver(r)
	snapRoot := t.TempDir()
	p := baseParams()
	p.Services = nil
	res, err := drv.Create(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	r.images = map[string]bool{}
	snap, err := drv.Snapshot(ctx, res.ID, "pre-edit", snapRoot, false)
	if err != nil {
		t.Fatal(err)
	}
	r.images[snap.SnapshotID] = true
	u := &inUseRunner{recordingRunner: r, inUse: map[string]bool{snap.SnapshotID: true}, dangling: map[string]bool{}}
	drv.Runner = u

	// The box runs from the snapshot image after a rollback, so only the name goes.
	out, err := drv.RemoveSnapshot(ctx, res.ID, "pre-edit", snapRoot)
	if err != nil || !out.ImageInUse {
		t.Fatalf("RemoveSnapshot = (%+v, %v)", out, err)
	}
	if len(r.find("untag", snap.SnapshotID)) != 1 {
		t.Fatalf("in-use snapshot image was not untagged: %v", r.calls)
	}
	if _, err := os.Stat(filepath.Join(snapRoot, res.ID)); !os.IsNotExist(err) {
		t.Fatalf("snapshot directory left behind: %v", err)
	}
	r.images[snap.SnapshotID] = false
	if _, err := drv.RemoveSnapshot(ctx, res.ID, "pre-edit", snapRoot); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("removing a missing snapshot: err = %v, want usage error", err)
	}

	// Removing the box frees the now nameless snapshot image it ran from.
	imageID := strings.Repeat("cd", 32)
	u.dangling[imageID] = true
	r.calls = nil
	if err := drv.Remove(ctx, res.ID, false); err != nil {
		t.Fatal(err)
	}
	if len(r.find("rmi", imageID)) != 1 {
		t.Fatalf("box removal did not free the dangling snapshot image: %v", r.calls)
	}
}

func TestRemoveSnapshotsDeletesEverySnapshot(t *testing.T) {
	ctx := context.Background()
	r := newRunner()
	drv := newDriver(r)
	snapRoot := t.TempDir()
	p := baseParams()
	p.Services = nil
	res, err := drv.Create(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	r.images = map[string]bool{}
	for _, n := range []string{"a", "b"} {
		snap, err := drv.Snapshot(ctx, res.ID, n, snapRoot, false)
		if err != nil {
			t.Fatal(err)
		}
		r.images[snap.SnapshotID] = true
	}
	removed, err := drv.RemoveSnapshots(ctx, res.ID, snapRoot)
	if err != nil || !slices.Equal(removed, []string{"a", "b"}) {
		t.Fatalf("RemoveSnapshots = (%v, %v)", removed, err)
	}
	if len(r.find("rmi")) != 2 {
		t.Fatalf("rmi calls = %v", r.find("rmi"))
	}
	if _, err := os.Stat(filepath.Join(snapRoot, res.ID)); !os.IsNotExist(err) {
		t.Fatalf("snapshot directory left behind: %v", err)
	}
}

// Anonymous volumes (image VOLUME paths such as redis /data) go with their container;
// the named /workspace volume stays unless removeVolume is set.
func TestRemoveDeletesAnonymousVolumes(t *testing.T) {
	ctx := context.Background()
	r := newRunner()
	drv := newDriver(r)
	res, err := drv.Create(ctx, baseParams())
	if err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := drv.Remove(ctx, res.ID, false); err != nil {
		t.Fatal(err)
	}
	rms := r.find("rm")
	if len(rms) < 2 {
		t.Fatalf("expected box and sidecar removals: %v", r.calls)
	}
	for _, c := range rms {
		if !slices.Contains(c, "--volumes") {
			t.Fatalf("podman rm without --volumes: %v", c)
		}
	}
	if len(r.find("volume", "rm")) != 0 {
		t.Fatalf("named /workspace volume removed without removeVolume: %v", r.calls)
	}
}
