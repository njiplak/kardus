package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/testhost"
)

func TestHostDaemonInstallConfirmsIdleBoxesAndPicksHighestVersion(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.host.InstallAgent("0.9.0")

	// Alpine / non-systemd host fails closed with exit code 5.
	e.host.Info.Systemd = false
	if code, _, _ := e.run("host", "daemon", "install", "vps", "--yes"); code != spec.ExitPrerequisite {
		t.Fatalf("non-systemd daemon install exit = %d, want 5", code)
	}
	e.host.Info.Systemd = true

	// Create a box with idle_timeout: 45m so confirmation is required.
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    idle_timeout: 45m\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	// Non-interactive without --yes refuses with exit code 3.
	if code, _, errOut := e.run("host", "daemon", "install", "vps"); code != spec.ExitPolicyTrust || !strings.Contains(errOut, "idle_timeout") {
		t.Fatalf("daemon install without --yes: code=%d err=%q", code, errOut)
	}

	// With --yes, installs unit pointing at highest installed version (0.9.0) with KillMode=process.
	out := e.mustRun("host", "daemon", "install", "vps", "--yes", "--json")
	if !strings.Contains(out, `"agent_version": "0.9.0"`) {
		t.Fatalf("daemon install did not pick highest version 0.9.0: %s", out)
	}
	unit := string(e.host.Files[e.host.Home+"/.config/systemd/user/kardus-agent.service"])
	if !strings.Contains(unit, "/0.9.0/kardus agent daemon") || !strings.Contains(unit, "KillMode=process") || !strings.Contains(unit, "Delegate=yes") {
		t.Fatalf("unexpected systemd unit:\n%s", unit)
	}
	if !e.host.Daemon {
		t.Fatal("daemon was not enabled/restarted on host")
	}
}

func TestSnapCreateListRollbackAndClone(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	out := e.mustRun(e.projectArgs("snap", "create", "dev", "before-refactor", "--json")...)
	if !strings.Contains(out, `"before-refactor"`) || !strings.Contains(out, `"commit"`) {
		t.Fatalf("snap create = %s", out)
	}

	out = e.mustRun(e.projectArgs("snap", "ls", "dev", "--json")...)
	if !strings.Contains(out, `"before-refactor"`) {
		t.Fatalf("snap ls = %s", out)
	}

	out = e.mustRun(e.projectArgs("snap", "rollback", "dev", "before-refactor", "--json")...)
	if !strings.Contains(out, `"running"`) {
		t.Fatalf("snap rollback = %s", out)
	}

	out = e.mustRun(e.projectArgs("clone", "dev", "try2", "--snapshot", "before-refactor", "--json")...)
	if !strings.Contains(out, `"box": "try2"`) || len(e.host.Driver.Boxes) != 2 {
		t.Fatalf("clone = %s (boxes=%d)", out, len(e.host.Driver.Boxes))
	}

	// Cloned boxes are not declared in kardus.yml, yet lifecycle commands must still find them.
	out = e.mustRun(e.projectArgs("stop", "try2", "--json")...)
	if !strings.Contains(out, `"box": "try2"`) || !strings.Contains(out, `"stopped"`) {
		t.Fatalf("stop cloned box = %s", out)
	}
	out = e.mustRun(e.projectArgs("rm", "try2", "--volumes", "--json")...)
	if !strings.Contains(out, `"box": "try2"`) || len(e.host.Driver.Boxes) != 1 {
		t.Fatalf("rm cloned box = %s (boxes=%d)", out, len(e.host.Driver.Boxes))
	}
	if code, _, errOut := e.run(e.projectArgs("rm", "does-not-exist")...); code != spec.ExitUsageConfig || !strings.Contains(errOut, "unknown box") {
		t.Fatalf("rm unknown box: code=%d err=%q", code, errOut)
	}
}

func TestUpAutoPlacementSelectsLeastLoadedHost(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost() // "vps" on fakeTarget

	// Configure "vps" as heavily loaded and add "fast" with lots of free RAM/CPU.
	e.host.Stats = protocol.HostStats{TotalCPUs: 8, FreeCPUs: 0.5, TotalRAMBytes: 16 << 30, FreeRAMBytes: 1 << 30, ActiveBoxes: 5}

	fast := testhost.New(filepath.Join(e.dir, "faststate"))
	fast.Stats = protocol.HostStats{TotalCPUs: 8, FreeCPUs: 7.0, TotalRAMBytes: 16 << 30, FreeRAMBytes: 14 << 30, ActiveBoxes: 0}
	fast.InstallAgent("0.1.0-dev")
	e.tr.Hosts["dev@fast.example"] = fast
	if err := config.SetGlobalHost(e.cfg, "fast", config.HostConfig{SSH: "dev@fast.example", Tags: []string{"arch:amd64", "eu"}}); err != nil {
		t.Fatal(err)
	}

	if err := config.SetGlobalHost(e.cfg, "vps", config.HostConfig{SSH: fakeTarget, Tags: []string{"arch:amd64", "eu"}}); err != nil {
		t.Fatal(err)
	}
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    need: [eu]\n    cpus: 2\n    memory: 4g\n    sync:\n      mode: manual\n")

	out := e.mustRun(e.projectArgs("--host", "auto", "up", "--json")...)
	if !strings.Contains(out, `"host": "fast"`) {
		t.Fatalf("auto placement did not choose least loaded host 'fast': %s", out)
	}
	if len(fast.Driver.Boxes) != 1 || len(e.host.Driver.Boxes) != 0 {
		t.Fatalf("box counts: fast=%d vps=%d", len(fast.Driver.Boxes), len(e.host.Driver.Boxes))
	}
}
