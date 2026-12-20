package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

func TestSyncPushAndPullRoundTripWithNoisyBashrc(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")

	// Add a sample file in the project directory to push.
	if err := os.WriteFile(filepath.Join(e.proj, "artifact.txt"), []byte("built-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustRun(e.projectArgs("up")...)

	var pushedTar bytes.Buffer
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		if len(o.Env) != 0 {
			t.Errorf("tar exec leaked secrets into env: %+v", o.Env)
		}
		if len(o.Command) == 3 && o.Command[0] == "/bin/sh" {
			return 0 // command -v tar succeeds
		}
		if len(o.Command) > 1 && o.Command[0] == "tar" && o.Command[1] == "-xf" {
			_, _ = io.Copy(&pushedTar, o.Stdin)
			return 0
		}
		if len(o.Command) > 1 && o.Command[0] == "tar" && o.Command[1] == "-cf" {
			// The pull path must carry a "./" prefix so tar never reads it as an option.
			if o.Command[len(o.Command)-1] != "./out" {
				return 2
			}
			tw := tar.NewWriter(o.Stdout)
			_ = tw.WriteHeader(&tar.Header{Name: "out/result.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 7})
			_, _ = tw.Write([]byte("pulled!"))
			// Include an escaping symlink to verify pull skips it safely.
			_ = tw.WriteHeader(&tar.Header{Name: "out/escape", Typeflag: tar.TypeSymlink, Linkname: "../../../../etc/passwd"})
			_ = tw.Close()
			return 0
		}
		return 0
	}

	out := e.mustRun(e.projectArgs("sync", "push", "dev", "--json")...)
	if !strings.Contains(out, `"files":`) || pushedTar.Len() == 0 {
		t.Fatalf("sync push produced no tar payload: %s", out)
	}

	dest := t.TempDir()
	out = e.mustRun(e.projectArgs("sync", "pull", "dev", "out", "--dest", dest, "--json")...)
	if !strings.Contains(out, `"skipped_symlinks"`) {
		t.Fatalf("sync pull JSON missing skipped_symlinks: %s", out)
	}
	got, err := os.ReadFile(filepath.Join(dest, "out", "result.txt"))
	if err != nil || string(got) != "pulled!" {
		t.Fatalf("pulled file = (%q, %v)", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "out", "escape")); !os.IsNotExist(err) {
		t.Fatal("escaping symlink was not skipped during sync pull")
	}
}

func TestExposeForwardsMappedPort(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    ports:\n      - 3000\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	// Undeclared port exits 2.
	if code, _, _ := e.run(e.projectArgs("expose", "dev", "9999")...); code != spec.ExitUsageConfig {
		t.Fatalf("expose undeclared port exit = %d, want 2", code)
	}

	out := e.mustRun(e.projectArgs("expose", "dev", "3000", "--local-port", "13000", "--json")...)
	if !strings.Contains(out, `"http://127.0.0.1:13000"`) {
		t.Fatalf("expose JSON = %s", out)
	}
	if len(e.host.Tunnels) != 1 || e.host.Tunnels[0].LocalPort != 13000 || e.host.Tunnels[0].RemotePort != 41000 {
		t.Fatalf("recorded tunnels = %+v", e.host.Tunnels)
	}

	// A busy local port fails before the endpoint is printed or a tunnel starts.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	code, out, errOut := e.run(e.projectArgs("expose", "dev", "3000", "--local-port", port, "--json")...)
	if code != spec.ExitUsageConfig || out != "" || !strings.Contains(errOut, spec.ReasonPortInUse) || len(e.host.Tunnels) != 1 {
		t.Fatalf("expose on busy port: code=%d out=%q err=%q tunnels=%d", code, out, errOut, len(e.host.Tunnels))
	}
}

func TestHostCheckPruneAndHostRmPurge(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.host.InstallAgent("0.0.1")
	e.host.InstallAgent("0.0.2")

	out := e.mustRun("host", "check", "vps", "--prune", "--json")
	if !strings.Contains(out, `"0.0.1"`) || !strings.Contains(out, `"0.0.2"`) {
		t.Fatalf("host check --prune = %s", out)
	}
	if e.host.Installed["0.0.1"] || e.host.Installed["0.0.2"] || !e.host.Installed[version.Version] {
		t.Fatalf("installed agents after prune = %+v", e.host.Installed)
	}

	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)
	if len(e.host.Driver.Boxes) != 1 {
		t.Fatal("expected 1 box before host rm --purge")
	}

	out = e.mustRun("host", "rm", "vps", "--purge", "--json")
	if !strings.Contains(out, `"purged_boxes"`) || len(e.host.Driver.Boxes) != 0 {
		t.Fatalf("host rm --purge failed: boxes=%d out=%s", len(e.host.Driver.Boxes), out)
	}
}

func TestDoctorChecksLocalAndHosts(t *testing.T) {
	e := newSliceEnv(t)
	t.Chdir(e.dir)
	e.addHost()
	origLook := lookPath
	lookPath = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	t.Cleanup(func() { lookPath = origLook })

	out := e.mustRun("doctor", "--json")
	if !strings.Contains(out, `"git-remote-kardus"`) || !strings.Contains(out, `"host": "vps"`) {
		t.Fatalf("doctor output = %s", out)
	}
}

func TestGitRemoteHelperConnectBehindNoisyBashrc(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	// Point default config discovery at the test workspace.
	t.Setenv("KARDUS_CONFIG", e.cfg)
	t.Setenv("KARDUS_PROJECT_FILE", filepath.Join(e.proj, "kardus.yml"))

	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		if len(o.Env) != 0 {
			t.Errorf("git exec leaked secrets into env: %+v", o.Env)
		}
		if len(o.Command) == 3 && o.Command[0] == "/bin/sh" {
			return 0 // command -v git
		}
		if len(o.Command) == 2 && o.Command[0] == "git-upload-pack" {
			_, _ = io.ReadAll(o.Stdin)
			_, _ = io.WriteString(o.Stdout, "0000")
			return 0
		}
		return 0
	}

	var out, errBuf bytes.Buffer
	code := RunGitRemoteHelper(context.Background(), []string{"kardus", "kardus://dev"}, IO{
		In:  strings.NewReader("capabilities\nconnect git-upload-pack\n0000"),
		Out: &out,
		Err: &errBuf,
	})
	if code != 0 {
		t.Fatalf("RunGitRemoteHelper code=%d stderr=%s", code, errBuf.String())
	}
	if out.String() != "connect\n\n\n0000" {
		t.Fatalf("git-remote-kardus stdout = %q, want %q", out.String(), "connect\n\n\n0000")
	}
}

func TestShForwardAgentPolicyAndRelay(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	origTTY := ttyCheck
	ttyCheck = func(any) bool { return true }
	t.Cleanup(func() { ttyCheck = origTTY })

	// Rejected with exit code 3 when policy.allow_forward_agent is false.
	if code, _, _ := e.run(e.projectArgs("sh", "dev", "--forward-agent")...); code != spec.ExitPolicyTrust {
		t.Fatalf("sh --forward-agent with policy false: exit=%d, want 3", code)
	}

	// Enable policy.allow_forward_agent and verify warning + relay start + AgentSocket env.
	if err := config.SetGlobalHost(e.cfg, "vps", config.HostConfig{
		SSH: fakeTarget, Tags: []string{"arch:amd64"},
		Policy: config.HostPolicy{AllowForwardAgent: true},
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_AUTH_SOCK", "/tmp/fake-host-agent.sock")

	var gotAgentSock string
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		if len(o.Command) >= 3 && o.Command[1] == "agent" && o.Command[2] == "ssh-relay" {
			// Emit relayFrameReady (type 4, id 0, len 0) and wait until stdin closes.
			var hdr [9]byte
			hdr[0] = 4
			binary.BigEndian.PutUint32(hdr[1:5], 0)
			binary.BigEndian.PutUint32(hdr[5:9], 0)
			_, _ = o.Stdout.Write(hdr[:])
			_, _ = io.Copy(io.Discard, o.Stdin)
			return 0
		}
		if o.AgentSocket != "" {
			gotAgentSock = o.AgentSocket
		}
		return 0
	}

	code, _, errOut := e.run(e.projectArgs("sh", "dev", "--forward-agent")...)
	if code != 0 {
		t.Fatalf("sh --forward-agent exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "WARNING: WHILE --forward-agent IS ACTIVE") {
		t.Fatalf("missing --forward-agent warning in stderr: %q", errOut)
	}
	if !strings.HasPrefix(gotAgentSock, "/run/kardus/ssh-agent-") {
		t.Fatalf("AgentSocket passed to box shell = %q", gotAgentSock)
	}
}
