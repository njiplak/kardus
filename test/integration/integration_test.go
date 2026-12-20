//go:build integration

// Package integration runs Kardus against a real non-root SSH host with rootless Podman.
// Start the disposable host with test/integration/host/run.sh, export the variables it
// prints, then run:
//
//	go test -tags integration -v ./test/integration/...
//
// KARDUS_TEST_SSH names the target (user@host[:port] or an ssh_config alias) and
// KARDUS_SSH_CONFIG optionally points ssh at a dedicated config file.
package integration

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ilzam.dev/kardus/internal/bootstrap"
	"ilzam.dev/kardus/internal/cli"
	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

func target(t *testing.T) string {
	t.Helper()
	tgt := os.Getenv("KARDUS_TEST_SSH")
	if tgt == "" {
		t.Skip("KARDUS_TEST_SSH is not set; start test/integration/host/run.sh first")
	}
	return tgt
}

func sshTransport(t *testing.T) *transport.SSH {
	s := &transport.SSH{ControlPath: filepath.Join(t.TempDir(), "%C"), ControlPersist: "30s"}
	if cfg := os.Getenv("KARDUS_SSH_CONFIG"); cfg != "" {
		s.ExtraArgs = []string{"-F", cfg}
	}
	return s
}

// buildAgent cross-compiles the static host agent for the host architecture.
func buildAgent(t *testing.T, arch string) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	out := filepath.Join(t.TempDir(), "kardus-linux-"+arch)
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/kardus")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build host agent: %v\n%s", err, msg)
	}
	return out
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	return c
}

// TestAgentStdioBehindNoisyBashrc pushes the host agent and runs agent.hello and
// host.info through a login shell that prints noise before every command.
func TestAgentStdioBehindNoisyBashrc(t *testing.T) {
	tgt := target(t)
	tr := sshTransport(t)
	c := ctx(t)

	raw, err := transport.Output(c, tr, tgt, []string{"true"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.Stdout) == 0 {
		t.Log("warning: the test host printed no login noise; banner framing is not exercised")
	}

	home, arch, err := bootstrap.HomeAndArch(c, tr, tgt)
	if err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Push(c, tr, tgt, home, version.Version, mustRead(t, buildAgent(t, arch))); err != nil {
		t.Fatal(err)
	}
	rpc, err := hostclient.Dial(c, tr, tgt, version.Version)
	if err != nil {
		t.Fatalf("agent stdio through noisy bashrc: %v", err)
	}
	defer rpc.Close()
	var info protocol.HostInfo
	if err := rpc.Call(c, protocol.MethodHostInfo, nil, &info); err != nil {
		t.Fatal(err)
	}
	v, ok := hostfacts.ParseVersion(info.PodmanVersion)
	if !ok || !hostfacts.AtLeast(v, hostfacts.MinPodman) || !info.Rootless {
		t.Fatalf("host.info = %+v", info)
	}
}

// TestRunBehindNoisyBashrc drives the real CLI: host add, up, run (exact output and
// exit codes), then rm --volumes.
func TestRunBehindNoisyBashrc(t *testing.T) {
	tgt := target(t)
	c := ctx(t)
	dir := t.TempDir()
	for k, v := range map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(dir, "config"),
		"XDG_STATE_HOME":  filepath.Join(dir, "state"),
		"XDG_CACHE_HOME":  filepath.Join(dir, "cache"),
		"XDG_DATA_HOME":   filepath.Join(dir, "data"),
		"KARDUS_CONFIG":   "",
		"KARDUS_HOST":     "",
	} {
		t.Setenv(k, v)
	}
	_, arch, err := bootstrap.HomeAndArch(c, sshTransport(t), tgt)
	if err != nil {
		t.Fatal(err)
	}
	agentBin := buildAgent(t, arch)
	t.Setenv("KARDUS_AGENT_BINARY", agentBin)

	kardus := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := cli.Execute(c, args, cli.IO{In: strings.NewReader(""), Out: &out, Err: &errb})
		return code, out.String(), errb.String()
	}
	must := func(args ...string) string {
		code, out, errOut := kardus(args...)
		if code != 0 {
			t.Fatalf("kardus %s: exit %d\n%s\n%s", strings.Join(args, " "), code, out, errOut)
		}
		return out
	}

	must("host", "add", "itest", tgt, "--owner", "itest", "--agent-binary", agentBin, "--json")

	proj := filepath.Join(dir, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := "version: 1\nproject: itest\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    shell: /bin/sh\n    cpus: 1\n    memory: 512m\n    sync:\n      mode: manual\n"
	pf := filepath.Join(proj, "kardus.yml")
	if err := os.WriteFile(pf, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kardus("--file", pf, "rm", "dev", "--volumes") })

	must("--file", pf, "up", "--allow-unlimited")

	if code, out, errOut := kardus("--file", pf, "run", "dev", "--", "echo", "hello"); code != 0 || out != "hello\n" {
		t.Fatalf("run echo through noisy bashrc: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if code, _, _ := kardus("--file", pf, "run", "dev", "--", "sh", "-c", "exit 7"); code != 7 {
		t.Fatalf("run exit code = %d, want 7", code)
	}
	if code, _, _ := kardus("--file", pf, "run", "missing", "--", "true"); code != 125 {
		t.Fatalf("run setup failure code = %d, want 125", code)
	}
}

// TestSecretsNeverLeakAndSyncPullBehindNoisyBashrc verifies that:
//  1. Injected secrets reach "kardus run" through /run/kardus/env (tmpfs) and NEVER appear
//     in "podman inspect" on the host (docs/02-security-and-os-portability.md section 6).
//  2. "kardus sync push" and "kardus sync pull" work behind noisy ~/.bashrc output and skip
//     escaping symlinks cleanly (docs/04-cli-and-host-protocol.md section 4.1).
func TestSecretsNeverLeakAndSyncPullBehindNoisyBashrc(t *testing.T) {
	tgt := target(t)
	tr := sshTransport(t)
	c := ctx(t)
	dir := t.TempDir()
	for k, v := range map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(dir, "config"),
		"XDG_STATE_HOME":  filepath.Join(dir, "state"),
		"XDG_CACHE_HOME":  filepath.Join(dir, "cache"),
		"XDG_DATA_HOME":   filepath.Join(dir, "data"),
		"KARDUS_CONFIG":   "",
		"KARDUS_HOST":     "",
	} {
		t.Setenv(k, v)
	}
	_, arch, err := bootstrap.HomeAndArch(c, tr, tgt)
	if err != nil {
		t.Fatal(err)
	}
	agentBin := buildAgent(t, arch)
	t.Setenv("KARDUS_AGENT_BINARY", agentBin)

	kardus := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := cli.Execute(c, args, cli.IO{In: strings.NewReader(""), Out: &out, Err: &errb})
		return code, out.String(), errb.String()
	}
	must := func(args ...string) string {
		code, out, errOut := kardus(args...)
		if code != 0 {
			t.Fatalf("kardus %s: exit %d\n%s\n%s", strings.Join(args, " "), code, out, errOut)
		}
		return out
	}

	must("host", "add", "itest", tgt, "--owner", "itest", "--agent-binary", agentBin, "--json")

	proj := filepath.Join(dir, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	const secretVal = "kardus-super-secret-canary-9f8e7d"
	if err := os.WriteFile(filepath.Join(proj, ".env.local"), []byte("KARDUS_SECRET="+secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "local.txt"), []byte("from-workstation\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := "version: 1\nproject: itest-sec\nboxes:\n  sec:\n    image: docker.io/library/alpine:3.20\n    shell: /bin/sh\n    cpus: 1\n    memory: 512m\n    sync:\n      mode: push-on-up\n"
	localManifest := "version: 1\nboxes:\n  sec:\n    env_file: .env.local\n"
	pf := filepath.Join(proj, "kardus.yml")
	if err := os.WriteFile(pf, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "kardus.local.yml"), []byte(localManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kardus("--file", pf, "rm", "sec", "--volumes") })

	must("--file", pf, "up", "--allow-unlimited")

	// Secret must reach "kardus run" via /run/kardus/env.
	if code, out, errOut := kardus("--file", pf, "run", "sec", "--", "printenv", "KARDUS_SECRET"); code != 0 || strings.TrimSpace(out) != secretVal {
		t.Fatalf("secret not loaded into run: code=%d out=%q err=%q", code, out, errOut)
	}

	// Secret must NEVER appear anywhere in "podman inspect" on the host.
	res, err := transport.Output(c, tr, tgt, []string{"podman", "ps", "-aq", "--filter", "label=dev.ilzam.kardus.owner=itest"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cid := range strings.Fields(string(res.Stdout)) {
		insp, err := transport.Output(c, tr, tgt, []string{"podman", "inspect", cid}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(insp.Stdout), secretVal) {
			t.Fatalf("SECRET LEAKED into podman inspect for container %s", cid)
		}
	}

	// Verify push-on-up delivered local.txt, create an artifact + escaping symlink in /workspace, then sync pull.
	if code, out, errOut := kardus("--file", pf, "run", "sec", "--", "cat", "/workspace/local.txt"); code != 0 || out != "from-workstation\n" {
		t.Fatalf("push-on-up file missing: code=%d out=%q err=%q", code, out, errOut)
	}
	must("--file", pf, "run", "sec", "--", "sh", "-c", "mkdir -p /workspace/out && echo artifact-ok > /workspace/out/a.txt && ln -s /etc/passwd /workspace/out/escape")

	pullDst := t.TempDir()
	must("--file", pf, "sync", "pull", "sec", "out", "--dest", pullDst)
	got, err := os.ReadFile(filepath.Join(pullDst, "out", "a.txt"))
	if err != nil || strings.TrimSpace(string(got)) != "artifact-ok" {
		t.Fatalf("pulled artifact = (%q, %v)", got, err)
	}
	if _, err := os.Lstat(filepath.Join(pullDst, "out", "escape")); !os.IsNotExist(err) {
		t.Fatal("escaping symlink was not skipped during integration sync pull")
	}
}

// TestGitPushAndFetchBehindNoisyBashrc verifies git-remote-kardus push and fetch
// (including strict ai/* fetch refspec filtering) through a noisy ~/.bashrc login shell
// (docs/02 section 7.3 and docs/04 section 4.1).
func TestGitPushAndFetchBehindNoisyBashrc(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	tgt := target(t)
	tr := sshTransport(t)
	c := ctx(t)
	dir := t.TempDir()
	for k, v := range map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(dir, "config"),
		"XDG_STATE_HOME":  filepath.Join(dir, "state"),
		"XDG_CACHE_HOME":  filepath.Join(dir, "cache"),
		"XDG_DATA_HOME":   filepath.Join(dir, "data"),
		"KARDUS_CONFIG":   "",
		"KARDUS_HOST":     "",
	} {
		t.Setenv(k, v)
	}
	_, arch, err := bootstrap.HomeAndArch(c, tr, tgt)
	if err != nil {
		t.Fatal(err)
	}
	agentBin := buildAgent(t, arch)
	t.Setenv("KARDUS_AGENT_BINARY", agentBin)

	// Build local workstation kardus + git-remote-kardus symlink so git invokes the helper.
	_, file, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(file), "..", "..")
	localBinDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(localBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	localKardus := filepath.Join(localBinDir, "kardus")
	buildLocal := exec.Command("go", "build", "-trimpath", "-o", localKardus, "./cmd/kardus")
	buildLocal.Dir = repoRoot
	if out, err := buildLocal.CombinedOutput(); err != nil {
		t.Fatalf("build local kardus: %v\n%s", err, out)
	}
	if err := os.Symlink(localKardus, filepath.Join(localBinDir, "git-remote-kardus")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", localBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	proj := filepath.Join(dir, "gitproj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(c, "git", append([]string{"-C", proj}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "itest@kardus.local")
	runGit("config", "user.name", "itest")
	manifest := "version: 1\nproject: itest-git\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    shell: /bin/sh\n    cpus: 1\n    memory: 512m\n    sync:\n      mode: manual\n"
	pf := filepath.Join(proj, "kardus.yml")
	if err := os.WriteFile(pf, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "kardus.yml")
	runGit("commit", "-m", "initial")

	runLocal := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(c, localKardus, args...)
		cmd.Dir = proj
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kardus %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	runLocal("host", "add", "itest", tgt, "--owner", "itest", "--agent-binary", agentBin, "--json")
	t.Cleanup(func() { _ = exec.CommandContext(c, localKardus, "--file", pf, "rm", "dev", "--volumes").Run() })

	runLocal("--file", pf, "up", "--allow-unlimited")
	runLocal("--file", pf, "run", "dev", "--", "apk", "add", "--no-cache", "git")
	runLocal("--file", pf, "run", "dev", "--", "git", "init", "/workspace")
	runLocal("--file", pf, "run", "dev", "--", "git", "-C", "/workspace", "config", "receive.denyCurrentBranch", "updateInstead")

	runGit("remote", "add", "kardus", "kardus://dev")
	runGit("config", "--replace-all", "remote.kardus.fetch", "+refs/heads/ai/*:refs/remotes/kardus/ai/*")
	runGit("config", "remote.kardus.fetch.recurseSubmodules", "false")
	runGit("-c", "submodule.recurse=false", "push", "kardus", "HEAD")

	// Create an ai/work branch and a spoofed fake-main branch inside the box; fetch must pull only ai/work.
	runLocal("--file", pf, "run", "dev", "--", "sh", "-c",
		"cd /workspace && git config user.email bot@kardus.local && git config user.name bot && "+
			"git checkout -b ai/work && echo ok > ai.txt && git add ai.txt && git commit -m bot && "+
			"git checkout -b spoofed-main")
	runGit("fetch", "kardus")

	refs := runGit("for-each-ref", "--format=%(refname)", "refs/remotes/kardus/")
	if !strings.Contains(refs, "refs/remotes/kardus/ai/work") {
		t.Fatalf("expected refs/remotes/kardus/ai/work in fetched refs:\n%s", refs)
	}
	if strings.Contains(refs, "spoofed-main") {
		t.Fatalf("refspec leak: non-prefix branch appeared in fetched refs:\n%s", refs)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
