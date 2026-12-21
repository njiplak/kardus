package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime/runtimetest"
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

// Rollback and clone recreate the container, so its /run/kardus/env tmpfs starts empty.
// kardus run reads that file but never writes it, so these commands write it again.
func TestRollbackAndDeclaredCloneWriteEnv(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nproject: payments\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    env:\n      - APP_ENV=development\n    sync:\n      mode: manual\n  try:\n    image: docker.io/library/alpine:3.20\n    env:\n      - APP_ENV=try\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up", "dev")...)
	e.mustRun(e.projectArgs("snap", "create", "dev", "pre-edit")...)

	out := e.mustRun(e.projectArgs("snap", "rollback", "dev", "pre-edit", "--json")...)
	if !strings.Contains(out, `"env_written": true`) {
		t.Fatalf("snap rollback = %s", out)
	}
	var dev, try, other *runtimetest.Box
	for _, b := range e.host.Driver.Boxes {
		if b.Record.Box == "dev" {
			dev = b
		}
	}
	if dev == nil || !slices.Equal(dev.Env, []string{"APP_ENV=development"}) {
		t.Fatalf("env after rollback = %+v", dev)
	}

	// A declared clone target gets its own env; an undeclared clone gets none.
	out = e.mustRun(e.projectArgs("clone", "dev", "try", "--json")...)
	if !strings.Contains(out, `"env_written": true`) {
		t.Fatalf("declared clone = %s", out)
	}
	out = e.mustRun(e.projectArgs("clone", "dev", "scratch", "--json")...)
	if !strings.Contains(out, `"env_written": false`) {
		t.Fatalf("undeclared clone = %s", out)
	}
	for _, b := range e.host.Driver.Boxes {
		switch b.Record.Box {
		case "try":
			try = b
		case "scratch":
			other = b
		}
	}
	if try == nil || !slices.Equal(try.Env, []string{"APP_ENV=try"}) || other == nil || len(other.Env) != 0 {
		t.Fatalf("clone env: try=%+v scratch=%+v", try, other)
	}
}

// A trust refusal stops rollback before the host changes the box.
func TestRollbackChecksTrustFirst(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)
	e.mustRun(e.projectArgs("snap", "create", "dev", "pre-edit")...)
	starts := 0
	for _, b := range e.host.Driver.Boxes {
		starts = b.Starts
	}

	// A git pull adds a bare env name that needs approval.
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    env:\n      - SECRET_TOKEN\n    sync:\n      mode: manual\n")
	if code, _, errOut := e.run(e.projectArgs("snap", "rollback", "dev", "pre-edit", "--json")...); code != spec.ExitPolicyTrust {
		t.Fatalf("rollback without trust: code=%d err=%q", code, errOut)
	}
	for _, b := range e.host.Driver.Boxes {
		if b.Starts != starts {
			t.Fatal("box was rolled back although trust approval failed")
		}
	}
}

func TestSnapRmAndRmSnapshots(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)
	for _, n := range []string{"pre-edit", "base", "keep"} {
		e.mustRun(e.projectArgs("snap", "create", "dev", n)...)
	}

	// The agent loop: roll back, then remove the snapshot the box now runs from.
	e.mustRun(e.projectArgs("snap", "rollback", "dev", "pre-edit")...)
	out := e.mustRun(e.projectArgs("snap", "rm", "dev", "pre-edit", "--json")...)
	if !strings.Contains(out, `"image_in_use": true`) {
		t.Fatalf("snap rm = %s", out)
	}
	out = e.mustRun(e.projectArgs("snap", "rm", "dev", "base")...)
	if !strings.Contains(out, "Removed snapshot base") || strings.Contains(out, "still runs") {
		t.Fatalf("snap rm = %s", out)
	}
	if code, _, _ := e.run(e.projectArgs("snap", "rm", "dev", "base")...); code != spec.ExitUsageConfig {
		t.Fatalf("snap rm of a missing snapshot exit = %d", code)
	}

	// kardus rm names the snapshots it keeps; --snapshots removes them.
	code, out, errOut := e.run(e.projectArgs("rm", "dev", "--json")...)
	if code != 0 || !strings.Contains(out, `"kept_snapshots": [`) || !strings.Contains(out, `"keep"`) {
		t.Fatalf("rm: code=%d out=%s err=%s", code, out, errOut)
	}
	e.mustRun(e.projectArgs("up")...)
	e.mustRun(e.projectArgs("snap", "create", "dev", "again")...)
	out = e.mustRun(e.projectArgs("rm", "dev", "--snapshots", "--json")...)
	if !strings.Contains(out, `"again"`) || !strings.Contains(out, `"kept_snapshots": []`) {
		t.Fatalf("rm --snapshots = %s", out)
	}
}

// daemon install makes the global templates the whole pre-warm list on the host.
func TestDaemonInstallReplacesPrewarmList(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	base, err := os.ReadFile(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	prewarmFile := filepath.Join(e.dir, "hoststate", "kardus", "prewarm.json")
	install := func(templates string) (string, string) {
		t.Helper()
		if err := os.WriteFile(e.cfg, append(append([]byte{}, base...), templates...), 0o600); err != nil {
			t.Fatal(err)
		}
		out := e.mustRun("host", "daemon", "install", "vps", "--yes", "--json")
		list, _ := os.ReadFile(prewarmFile)
		return out, string(list)
	}

	out, list := install("templates:\n  tiny:\n    image: docker.io/library/busybox:1.36.1\n  web:\n    image: docker.io/library/nginx:1.27\n")
	if !strings.Contains(out, "busybox:1.36.1") || !strings.Contains(list, "busybox:1.36.1") || !strings.Contains(list, "nginx:1.27") {
		t.Fatalf("first install: out=%s list=%s", out, list)
	}
	// Removing a template stops its pre-warming; removing all templates empties the list.
	_, list = install("templates:\n  tiny:\n    image: docker.io/library/busybox:1.36.1\n")
	if !strings.Contains(list, "busybox:1.36.1") || strings.Contains(list, "nginx") {
		t.Fatalf("after removing a template: %s", list)
	}
	// On an already-running daemon, prewarm.json is replaced before systemctl restarts
	// the unit so the restarted daemon does not pull a just-removed template on startup.
	beforeCmds := len(e.host.Commands)
	out, list = install("")
	if strings.Contains(list, "busybox") || strings.Contains(out, "prewarm_images") {
		t.Fatalf("after removing all templates: out=%s list=%s", out, list)
	}
	stdioBeforeRestart := 0
	sawRestart := false
	for _, cmd := range e.host.Commands[beforeCmds:] {
		if len(cmd) >= 3 && cmd[1] == "agent" && cmd[2] == "stdio" && !sawRestart {
			stdioBeforeRestart++
		}
		if len(cmd) >= 3 && cmd[0] == "systemctl" && cmd[2] == "restart" {
			sawRestart = true
		}
	}
	// Expect 2 agent stdio calls before restart: initial host.info/box.list + pre-restart host.prewarm.
	if !sawRestart || stdioBeforeRestart < 2 {
		t.Fatalf("expected pre-restart host.prewarm call before systemctl restart (sawRestart=%v stdioBeforeRestart=%d)", sawRestart, stdioBeforeRestart)
	}
}

func TestUpSuppressesLayer1WarningsWhenDaemonRuns(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	base, err := os.ReadFile(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgAuto := string(base) + "\ndefaults:\n  host: auto\n"
	if err := os.WriteFile(e.cfg, []byte(cfgAuto), 0o600); err != nil {
		t.Fatal(err)
	}
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    idle_timeout: 45m\n    sync:\n      mode: manual\n")

	// Without daemon active, both --dry-run and up emit Layer 1 warnings.
	out := e.mustRun(e.projectArgs("up", "--dry-run", "--json")...)
	if !strings.Contains(out, `"warnings"`) || !strings.Contains(out, "idle_timeout=45m0s") || !strings.Contains(out, `defaults.host=\"auto\"`) {
		t.Fatalf("expected Layer 1 warnings without daemon on dry-run: %s", out)
	}
	out = e.mustRun(e.projectArgs("up", "--json")...)
	if !strings.Contains(out, `"warnings"`) || !strings.Contains(out, "idle_timeout=45m0s") || !strings.Contains(out, `defaults.host=\"auto\"`) {
		t.Fatalf("expected Layer 1 warnings without daemon on up: %s", out)
	}

	// Once the Layer 2 daemon runs, neither --dry-run nor up emits stale Layer 1 warnings.
	e.host.Daemon = true
	out = e.mustRun(e.projectArgs("up", "--dry-run", "--json")...)
	if strings.Contains(out, `"warnings"`) {
		t.Fatalf("unexpected Layer 1 warnings with daemon active on dry-run: %s", out)
	}
	out = e.mustRun(e.projectArgs("up", "--json")...)
	if strings.Contains(out, `"warnings"`) {
		t.Fatalf("unexpected Layer 1 warnings with daemon active on up: %s", out)
	}
}
