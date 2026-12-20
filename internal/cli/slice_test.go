package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/testhost"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
	"ilzam.dev/kardus/internal/xdg"
)

const fakeTarget = "dev@vps.example"

// sliceEnv is an isolated workstation (XDG dirs, global config) wired to fake hosts.
type sliceEnv struct {
	t        *testing.T
	dir      string
	cfg      string
	proj     string
	tr       *testhost.Transport
	host     *testhost.Host
	agentBin string
	stdin    string
}

func newSliceEnv(t *testing.T) *sliceEnv {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	for k, v := range map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(dir, "config"),
		"XDG_STATE_HOME":  filepath.Join(dir, "state"),
		"XDG_CACHE_HOME":  filepath.Join(dir, "cache"),
		"XDG_DATA_HOME":   filepath.Join(dir, "data"),
	} {
		t.Setenv(k, v)
	}
	for _, k := range []string{"KARDUS_CONFIG", "KARDUS_HOST", "KARDUS_PROJECT_FILE", "KARDUS_AGENT_BINARY"} {
		t.Setenv(k, "")
	}
	e := &sliceEnv{t: t, dir: dir, cfg: filepath.Join(dir, "config", "kardus", "kardus.yml"), proj: filepath.Join(dir, "proj")}
	e.host = testhost.New(filepath.Join(dir, "hoststate"))
	e.tr = &testhost.Transport{Hosts: map[string]*testhost.Host{fakeTarget: e.host}}
	e.agentBin = filepath.Join(dir, "kardus-linux-amd64")
	if err := os.WriteFile(e.agentBin, []byte("fake static host agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.proj, 0o755); err != nil {
		t.Fatal(err)
	}

	origTr, origTTY := newTransport, ttyCheck
	newTransport = func(xdg.Paths, *GlobalFlags, io.Writer) transport.Transport { return e.tr }
	ttyCheck = func(any) bool { return false }
	t.Cleanup(func() { newTransport, ttyCheck = origTr, origTTY })
	return e
}

func (e *sliceEnv) run(args ...string) (int, string, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	in := e.stdin
	e.stdin = ""
	code := Execute(context.Background(), args, IO{In: strings.NewReader(in), Out: &out, Err: &errb})
	return code, out.String(), errb.String()
}

func (e *sliceEnv) mustRun(args ...string) string {
	e.t.Helper()
	code, out, errOut := e.run(args...)
	if code != 0 {
		e.t.Fatalf("kardus %s: exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), code, out, errOut)
	}
	return out
}

func (e *sliceEnv) writeProject(manifest string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.proj, "kardus.yml"), []byte(manifest), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *sliceEnv) projectArgs(args ...string) []string {
	return append([]string{"--file", filepath.Join(e.proj, "kardus.yml")}, args...)
}

func (e *sliceEnv) addHost() {
	e.t.Helper()
	e.mustRun("host", "add", "vps", fakeTarget, "--tags", "eu", "--owner", "ilzam", "--agent-binary", e.agentBin, "--json")
}

const sliceProject = `version: 1
project: payments
boxes:
  dev:
    image: docker.io/library/alpine:3.20
    cpus: 1
    memory: 1g
    ports: [8080]
    services:
      db:
        image: docker.io/library/postgres:17
        cpus: 1
        memory: 1g
        env:
          - POSTGRES_PASSWORD=dev
    env:
      - APP_ENV=development
      - SECRET_TOKEN
    on_create:
      - echo hello
`

func TestHostAddRegistersHostWithArchTagAndPushesAgent(t *testing.T) {
	e := newSliceEnv(t)
	e.host.Noise = "Welcome to Ubuntu 24.04 (noisy ~/.bashrc)\nlast login: yesterday"
	out := e.mustRun("host", "add", "vps", fakeTarget, "--tags", "eu,fast-net", "--owner", "ilzam", "--agent-binary", e.agentBin, "--json")

	var res hostAddResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode host add JSON %q: %v", out, err)
	}
	if res.Arch != "amd64" || !slices.Equal(res.Tags, []string{"arch:amd64", "eu", "fast-net"}) {
		t.Fatalf("host add result = %+v", res)
	}
	if !e.host.Installed[version.Version] {
		t.Fatalf("host agent %s was not installed; commands: %v", version.Version, e.host.Calls())
	}
	raw, err := os.ReadFile(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := config.ParseGlobalManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if g.Owner != "ilzam" || g.Hosts["vps"].SSH != fakeTarget || g.Hosts["vps"].Runtime != "podman" {
		t.Fatalf("global manifest after host add = %+v", g)
	}

	if code, _, _ := e.run("host", "add", "vps", fakeTarget, "--agent-binary", e.agentBin); code != spec.ExitUsageConfig {
		t.Fatalf("second host add exit = %d, want %d", code, spec.ExitUsageConfig)
	}
}

func TestHostAddStopsOnMissingPrerequisitesAndBootstraps(t *testing.T) {
	e := newSliceEnv(t)
	e.host.Podman = ""
	e.host.Linger = false

	code, _, errOut := e.run("host", "add", "vps", fakeTarget, "--owner", "ilzam", "--agent-binary", e.agentBin)
	if code != spec.ExitPrerequisite {
		t.Fatalf("host add without --bootstrap exit = %d, want %d\n%s", code, spec.ExitPrerequisite, errOut)
	}
	for _, want := range []string{"sudo apt-get install -y podman uidmap passt", "sudo loginctl enable-linger dev"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("stderr missing setup command %q:\n%s", want, errOut)
		}
	}
	if e.host.Installed[version.Version] {
		t.Fatal("host agent pushed although prerequisites failed")
	}

	e.mustRun("host", "add", "vps", fakeTarget, "--bootstrap", "--agent-binary", e.agentBin)
	var ran []string
	for _, c := range e.host.TTYCalls {
		ran = append(ran, strings.Join(c, " "))
	}
	want := []string{"sudo apt-get update", "sudo apt-get install -y podman uidmap passt", "sudo loginctl enable-linger dev"}
	if !slices.Equal(ran, want) {
		t.Fatalf("bootstrap commands = %q, want %q", ran, want)
	}
}

func TestHostAddRefusesUnsignedAgentOnReleaseBuild(t *testing.T) {
	e := newSliceEnv(t)
	orig := version.Version
	version.Version = "0.2.0"
	t.Cleanup(func() { version.Version = orig })

	code, _, errOut := e.run("host", "add", "vps", fakeTarget, "--owner", "ilzam", "--agent-binary", e.agentBin)
	if code != spec.ExitPolicyTrust {
		t.Fatalf("unsigned release upload exit = %d, want %d\n%s", code, spec.ExitPolicyTrust, errOut)
	}
	if e.host.Installed["0.2.0"] {
		t.Fatal("unsigned binary was installed on a release build")
	}
}

func TestUpTrustShRunStopRmLifecycle(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.host.Noise = "motd: welcome"
	t.Setenv("SECRET_TOKEN", "s3cret")
	e.writeProject(sliceProject)

	// Scripted mode never prompts: unapproved env names fail with exit 3.
	if code, _, errOut := e.run(e.projectArgs("up", "--json")...); code != spec.ExitPolicyTrust {
		t.Fatalf("up without trust exit = %d, want 3\n%s", code, errOut)
	}

	// Interactive approval is stored and reused.
	ttyCheck = func(any) bool { return true }
	e.stdin = "y\n"
	e.mustRun(e.projectArgs("up")...)
	ttyCheck = func(any) bool { return false }

	if len(e.host.Driver.Boxes) != 1 {
		t.Fatalf("boxes on host = %d, want 1", len(e.host.Driver.Boxes))
	}
	var box *struct{}
	_ = box
	for id, b := range e.host.Driver.Boxes {
		if b.Record.Status != "running" {
			t.Fatalf("box %s status = %s", id, b.Record.Status)
		}
		if !slices.Equal(b.Env, []string{"APP_ENV=development", "SECRET_TOKEN=s3cret"}) {
			t.Fatalf("env written to /run/kardus/env = %q", b.Env)
		}
		if !b.Network.BlockMetadata || !b.Network.BlockPrivate || b.Network.Mode != spec.NetworkBridge {
			t.Fatalf("start used network %+v, want bridge with both blocks", b.Network)
		}
		if b.Params.Services["db"].Image != "docker.io/library/postgres:17" {
			t.Fatalf("create params services = %+v", b.Params.Services)
		}
	}
	hooks := e.host.Driver.ExecCalls()
	if len(hooks) != 1 || !slices.Equal(hooks[0].Opts.Command, []string{"/bin/sh", "-c", "echo hello"}) {
		t.Fatalf("on_create exec calls = %+v", hooks)
	}
	if !slices.Contains(hooks[0].Opts.Env, runtime.EnvVar{Key: "SECRET_TOKEN", Value: "s3cret"}) {
		t.Fatalf("hook env = %+v, want SECRET_TOKEN loaded from /run/kardus/env", hooks[0].Opts.Env)
	}

	// Second up starts the existing box and does not repeat hooks.
	out := e.mustRun(e.projectArgs("up", "--json")...)
	var up upResult
	if err := json.Unmarshal([]byte(out), &up); err != nil {
		t.Fatal(err)
	}
	if up.Created || up.HooksRun || up.Host != "vps" || up.Ports["8080"] == "" {
		t.Fatalf("second up = %+v", up)
	}

	// A creation-time change is reported as drift and applied only with --recreate.
	e.writeProject(strings.Replace(sliceProject, "cpus: 1\n    memory: 1g\n    ports", "cpus: 2\n    memory: 1g\n    ports", 1))
	out = e.mustRun(e.projectArgs("up", "--json")...)
	up = upResult{}
	_ = json.Unmarshal([]byte(out), &up)
	if up.Created || !slices.Equal(up.Drift, []string{"cpus"}) {
		t.Fatalf("drift up = %+v, want drift [cpus] without recreation", up)
	}
	out = e.mustRun(e.projectArgs("up", "--recreate", "--json")...)
	up = upResult{}
	_ = json.Unmarshal([]byte(out), &up)
	if !up.Created || !up.Recreated || !up.HooksRun {
		t.Fatalf("recreate up = %+v", up)
	}

	// kardus run returns the exact remote exit code and strips pre-banner noise.
	code, stdout, _ := e.run(e.projectArgs("run", "dev", "--", "echo", "hi")...)
	if code != 0 || stdout != "ran: echo hi\n" {
		t.Fatalf("run echo: code=%d stdout=%q", code, stdout)
	}
	if code, _, _ := e.run(e.projectArgs("run", "dev", "--", "exit", "7")...); code != 7 {
		t.Fatalf("run exit 7: code=%d", code)
	}
	e.host.DropExec = true
	code, _, errOut := e.run(e.projectArgs("run", "--", "exit", "0")...)
	e.host.DropExec = false
	if code != spec.ExitRunDisconnect || !strings.Contains(errOut, "remote result unknown") {
		t.Fatalf("run disconnect: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := e.run(e.projectArgs("run", "nope", "--", "true")...); code != spec.ExitRunSetup {
		t.Fatalf("run unknown box: code=%d, want 125", code)
	}

	// kardus sh attaches to tmux and removes the banner and noise from TTY output.
	ttyCheck = func(any) bool { return true }
	code, stdout, errOut = e.run(e.projectArgs("sh", "dev")...)
	ttyCheck = func(any) bool { return false }
	if code != 0 || stdout != "ran: tmux new-session -A -s kardus /bin/bash\n" {
		t.Fatalf("sh: code=%d stdout=%q stderr=%q", code, stdout, errOut)
	}

	ttyCheck = func(any) bool { return true }
	code, _, _ = e.run(e.projectArgs("sh", "dev", "--forward-agent")...)
	ttyCheck = func(any) bool { return false }
	if code != spec.ExitPolicyTrust {
		t.Fatalf("sh --forward-agent with policy false: code=%d, want 3", code)
	}

	out = e.mustRun(e.projectArgs("ls", "--json")...)
	var ls lsResult
	if err := json.Unmarshal([]byte(out), &ls); err != nil {
		t.Fatal(err)
	}
	if len(ls.Boxes) != 1 || ls.Boxes[0].Box != "dev" || ls.Boxes[0].Host != "vps" || ls.Boxes[0].Status != "running" {
		t.Fatalf("ls = %+v", ls)
	}

	e.mustRun(e.projectArgs("stop", "dev")...)
	for _, b := range e.host.Driver.Boxes {
		if b.Record.Status != "exited" {
			t.Fatalf("status after stop = %s", b.Record.Status)
		}
	}
	e.mustRun(e.projectArgs("rm", "dev", "--volumes")...)
	if len(e.host.Driver.Boxes) != 0 {
		t.Fatalf("boxes after rm = %d", len(e.host.Driver.Boxes))
	}
	if code, _, _ := e.run(e.projectArgs("stop", "dev")...); code != spec.ExitUsageConfig {
		t.Fatalf("stop after rm: code=%d, want 2", code)
	}
}

func TestUpInstallsMissingAgentAutomatically(t *testing.T) {
	e := newSliceEnv(t)
	e.mustRun("init", "--owner", "ilzam", "--file", filepath.Join(e.proj, "kardus.yml"), "--force")
	if err := config.SetGlobalHost(e.cfg, "vps", config.HostConfig{SSH: fakeTarget, Tags: []string{"arch:amd64"}}); err != nil {
		t.Fatal(err)
	}
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n")
	t.Setenv("KARDUS_AGENT_BINARY", e.agentBin)
	e.mustRun(e.projectArgs("up")...)
	if !e.host.Installed[version.Version] {
		t.Fatal("up did not push the missing host agent")
	}
}

func TestUpCreatesRestrictedNetworkBox(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    network:\n      mode: restricted\n")
	e.mustRun(e.projectArgs("up")...)
	if len(e.host.Driver.Boxes) != 1 {
		t.Fatal("restricted box was not created")
	}
	for _, b := range e.host.Driver.Boxes {
		if b.Network.Mode != spec.NetworkRestricted {
			t.Fatalf("box network mode = %q, want restricted", b.Network.Mode)
		}
	}
}

func TestUpRefusesDuplicateWhenMatchingHostIsUnreachable(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	other := testhost.New(filepath.Join(e.dir, "other"))
	other.Unreachable = true
	e.tr.Hosts["dev@gpu.example"] = other
	if err := config.SetGlobalHost(e.cfg, "gpu2", config.HostConfig{SSH: "dev@gpu.example", Tags: []string{"arch:amd64", "eu"}}); err != nil {
		t.Fatal(err)
	}
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    need: [eu]\n")

	code, _, errOut := e.run(e.projectArgs("up")...)
	if code != spec.ExitTransport || !strings.Contains(errOut, "gpu2") || !strings.Contains(errOut, "possible duplicate box") {
		t.Fatalf("up with unreachable candidate: code=%d stderr=%q", code, errOut)
	}
	if len(e.host.Driver.Boxes) != 0 {
		t.Fatal("box was created although a matching host did not answer")
	}
	// Commands that never create a box report the unreachable host without the
	// duplicate-box reason.
	for _, args := range [][]string{{"stop", "dev"}, {"run", "dev", "--", "true"}, {"snap", "ls", "dev"}} {
		code, _, errOut := e.run(e.projectArgs(args...)...)
		if !strings.Contains(errOut, "gpu2") || strings.Contains(errOut, "duplicate") {
			t.Fatalf("%v with unreachable candidate: code=%d stderr=%q", args, code, errOut)
		}
	}

	// An explicit --host skips the search, so the reachable host is used.
	e.mustRun(e.projectArgs("--host", "vps", "up")...)
	if len(e.host.Driver.Boxes) != 1 {
		t.Fatal("explicit --host did not create the box")
	}
}

func TestUpEnforcesHostPolicyCaps(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	max := 1.5
	if err := config.SetGlobalHost(e.cfg, "vps", config.HostConfig{SSH: fakeTarget, Tags: []string{"arch:amd64"}, Policy: config.HostPolicy{MaxCPUs: &max}}); err != nil {
		t.Fatal(err)
	}
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    cpus: 2\n")
	if code, _, errOut := e.run(e.projectArgs("up")...); code != spec.ExitPolicyTrust {
		t.Fatalf("over-cap up exit = %d, want 3\n%s", code, errOut)
	}
}

func TestHostCheckReportsMissingFirewall(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.mustRun("host", "check", "vps")
	e.host.Driver.MissingFirewall = []string{"kardus-0123456789ab"}
	code, out, _ := e.run("host", "check", "vps", "--json")
	if code != spec.ExitPrerequisite || !strings.Contains(out, `"firewall"`) || !strings.Contains(out, "kardus-0123456789ab") {
		t.Fatalf("host check with missing firewall: code=%d out=%s", code, out)
	}
}

func TestHostLsAndRm(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	out := e.mustRun("host", "ls", "--json")
	if !strings.Contains(out, `"podman_version": "5.2.1"`) || !strings.Contains(out, `"reachable": true`) {
		t.Fatalf("host ls = %s", out)
	}
	e.mustRun("host", "rm", "vps")
	raw, _ := os.ReadFile(e.cfg)
	g, err := config.ParseGlobalManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Hosts["vps"]; ok {
		t.Fatal("host rm left the host in global config")
	}
}

func TestAgentExecBadRequestPrintsBannerAndExits125(t *testing.T) {
	var out, errb bytes.Buffer
	code := Execute(context.Background(), []string{"agent", "exec", "--req", "!!!"}, IO{In: strings.NewReader(""), Out: &out, Err: &errb})
	if code != spec.ExitRunSetup || !strings.HasPrefix(out.String(), "KARDUS-AGENT 1\n") {
		t.Fatalf("agent exec bad request: code=%d stdout=%q", code, out.String())
	}
}

// A repository can ship its own ./kardus.local.yml, so the file content needs trust approval,
// and a local manifest that git tracks is refused outright.
func TestLocalManifestNeedsTrustAndMustBeUntracked(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nproject: payments\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n")
	secret := filepath.Join(e.dir, "workstation.env")
	if err := os.WriteFile(secret, []byte("API_TOKEN=s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(e.proj, "kardus.local.yml")
	localManifest := "version: 1\nboxes:\n  dev:\n    env_file: " + secret + "\n    network:\n      block_private: false\n"
	if err := os.WriteFile(local, []byte(localManifest), 0o644); err != nil {
		t.Fatal(err)
	}

	// Scripted mode fails with exit 3 before any host call.
	if code, _, errOut := e.run(e.projectArgs("up", "--json")...); code != spec.ExitPolicyTrust || !strings.Contains(errOut, "local manifest") {
		t.Fatalf("up with unapproved local manifest: exit %d, want 3\n%s", code, errOut)
	}
	if len(e.host.Driver.Boxes) != 0 {
		t.Fatalf("boxes on host = %d, want 0 before approval", len(e.host.Driver.Boxes))
	}

	// The prompt lists what the local manifest sets, and the approval is remembered.
	ttyCheck = func(any) bool { return true }
	e.stdin = "y\n"
	code, _, errOut := e.run(e.projectArgs("up")...)
	ttyCheck = func(any) bool { return false }
	if code != 0 {
		t.Fatalf("interactive up: exit %d\n%s", code, errOut)
	}
	for _, want := range []string{"env_file=" + secret, "network.block_private=false"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("trust prompt does not show %q:\n%s", want, errOut)
		}
	}
	e.mustRun(e.projectArgs("up", "--json")...)

	// Any change to the file needs a new approval.
	if err := os.WriteFile(local, []byte(localManifest+"    cpus: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := e.run(e.projectArgs("up", "--json")...); code != spec.ExitPolicyTrust {
		t.Fatalf("up after local manifest change: exit %d, want 3\n%s", code, errOut)
	}

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "kardus.local.yml"}} {
		if out, err := exec.Command("git", append([]string{"-C", e.proj}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if code, _, errOut := e.run(e.projectArgs("config", "explain", "dev")...); code != spec.ExitPolicyTrust || !strings.Contains(errOut, "tracked by git") {
		t.Fatalf("explain with tracked local manifest: exit %d, want 3\n%s", code, errOut)
	}
}

// kardus rm removes the leftovers of a declared box whose container is gone, such as after
// a failed rollback (bug_findings R1), instead of refusing with "does not exist yet".
func TestRmRemovesLeftoversOfBoxWithoutContainer(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nproject: payments\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n")
	e.mustRun(e.projectArgs("up", "--json")...)
	for id := range e.host.Driver.Boxes {
		delete(e.host.Driver.Boxes, id) // the container is gone, the state file stays
	}
	e.mustRun(e.projectArgs("rm", "dev", "--volumes")...)

	// Once the leftovers are gone, rm reports the box as unknown on its host.
	if code, _, errOut := e.run(e.projectArgs("rm", "dev")...); code != spec.ExitUsageConfig {
		t.Fatalf("second rm: exit %d, want 2\n%s", code, errOut)
	}
}

// kardus ls --all lists every box of the owner, so a broken ./kardus.yml must not block it.
func TestLsAllIgnoresBrokenProjectManifest(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("")
	if code, _, errOut := e.run(e.projectArgs("ls")...); code != spec.ExitUsageConfig {
		t.Fatalf("ls with empty manifest: exit %d, want 2\n%s", code, errOut)
	}
	out := e.mustRun(e.projectArgs("ls", "--all")...)
	if !strings.Contains(out, "PROJECT_ID") {
		t.Fatalf("ls --all header lacks PROJECT_ID:\n%s", out)
	}
}

// A clone is not declared in kardus.yml, so commands on it read the workdir from the host
// state the box was created with (bug_findings R8), not the /workspace default.
func TestCloneUsesSourceWorkdir(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nproject: payments\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    workdir: /workspace/app\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up", "--json")...)
	e.mustRun(e.projectArgs("clone", "dev", "dev-exp", "--json")...)
	e.mustRun(e.projectArgs("run", "dev-exp", "--", "pwd")...)
	calls := e.host.Driver.ExecCalls()
	last := calls[len(calls)-1]
	if !slices.Equal(last.Opts.Command, []string{"pwd"}) || last.Opts.Workdir != "/workspace/app" {
		t.Fatalf("run on clone used workdir %q (command %v), want /workspace/app", last.Opts.Workdir, last.Opts.Command)
	}
}
