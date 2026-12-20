package transport

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/spec"
)

func TestParseTarget(t *testing.T) {
	ok := map[string]Target{
		"homelab-ts":              {Host: "homelab-ts"},
		"ilzam@203.0.113.10":      {User: "ilzam", Host: "203.0.113.10"},
		"ilzam@203.0.113.10:2222": {User: "ilzam", Host: "203.0.113.10", Port: 2222},
		"vps.example.com:22":      {Host: "vps.example.com", Port: 22},
		"dev@[2001:db8::1]:22":    {User: "dev", Host: "2001:db8::1", Port: 22},
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Fatalf("ParseTarget(%q) = %+v, %v", in, got, err)
		}
	}
	for _, bad := range []string{
		"", "-oProxyCommand=evil", "dev@-oProxyCommand=x", "dev@host;rm", "dev@host:0", "dev@host:99999",
		"dev@host name", "dev@2001:db8::1", "dev@[nope]", "de v@host", "dev@host:22:33", "$(id)@host",
	} {
		if _, err := ParseTarget(bad); spec.ExitCode(err) != spec.ExitUsageConfig {
			t.Fatalf("ParseTarget(%q) accepted: %v", bad, err)
		}
	}
	if !(Target{User: "root", Host: "h"}).IsRoot() {
		t.Fatal("IsRoot")
	}
}

func TestValidateRemoteArgs(t *testing.T) {
	if err := ValidateRemoteArgs([]string{"~/.local/share/kardus/agent/0.1.0/kardus", "agent", "exec", "--req", "eyJraW5kIjoicnVuIn0"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {"-oX"}, {"ls", "a b"}, {"ls", "$(id)"}, {"ls", "a;b"}, {"cat", "`id`"}, {"ls", ""}} {
		if err := ValidateRemoteArgs(bad); err == nil {
			t.Fatalf("ValidateRemoteArgs(%q) accepted", bad)
		}
	}
}

// TestSSHCommandLine runs a fake ssh binary that prints its argv, so the real exec path
// and option ordering are covered without a network.
func TestSSHCommandLine(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "ssh")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	socketFallbackBase = t.TempDir()
	s := &SSH{Binary: fake, ControlPath: filepath.Join(dir, "ctl", "%C")}
	res, err := Output(context.Background(), s, "dev@vps.example:2222", []string{"uname", "-s", "-m"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	joined := strings.Join(args, " ")
	for _, want := range []string{"-o ControlMaster=auto", "-o ControlPath=" + s.controlPath(), "-p 2222", "-T -- dev@vps.example uname -s -m"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh argv %q missing %q", joined, want)
		}
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
	if info, err := os.Stat(filepath.Dir(s.controlPath())); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("control dir: %v %v", info, err)
	}

	code, err := s.RunTTY(context.Background(), "homelab", []string{"true"}, TTYOptions{Stdout: &strings.Builder{}})
	if err != nil || code != 3 {
		t.Fatalf("RunTTY = %d, %v", code, err)
	}
	// Agent forwarding needs its own connection: a ControlMaster opened without -A ignores
	// -A on a multiplexed session.
	var out strings.Builder
	if _, err := s.RunTTY(context.Background(), "homelab", []string{"true"}, TTYOptions{ForwardAgent: true, Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	fwd := strings.Join(strings.Fields(out.String()), " ")
	if !strings.Contains(fwd, "-o ControlMaster=no -o ControlPath=none") || strings.Contains(fwd, "ControlMaster=auto") || !strings.Contains(fwd, "-t -A") {
		t.Fatalf("forward-agent ssh argv = %q", fwd)
	}
	// A tunnel owns its listener only on its own connection (not through the ControlMaster).
	argvFile := filepath.Join(dir, "tunnel-argv")
	tunnel := &SSH{Binary: filepath.Join(dir, "ssh-tunnel"), ControlPath: s.ControlPath}
	if err := os.WriteFile(tunnel.Binary, []byte("#!/bin/sh\nprintf '%s ' \"$@\" > "+argvFile+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.ForwardLocal(context.Background(), "homelab", TunnelOptions{LocalPort: 18080, RemotePort: 38565}); err != nil {
		t.Fatal(err)
	}
	argv, _ := os.ReadFile(argvFile)
	if a := string(argv); !strings.Contains(a, "-o ControlMaster=no -o ControlPath=none") || strings.Contains(a, "ControlMaster=auto") || !strings.Contains(a, "-L 127.0.0.1:18080:127.0.0.1:38565") {
		t.Fatalf("tunnel ssh argv = %q", a)
	}
	if _, err := s.OpenStream(context.Background(), "-oProxyCommand=sh", []string{"true"}, nil); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("option injection target accepted: %v", err)
	}
}

// ssh can exit 0 while a helper child (ProxyCommand, a ControlPersist master) still holds
// its stderr pipe. WaitDelay then ends the wait, and that must stay a success, not exit -1.
func TestStreamSucceedsWhenHelperKeepsStderrOpen(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "ssh")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nsleep 2 >&2 &\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &SSH{Binary: fake, ControlPath: filepath.Join(dir, "ctl", "%C")}
	var stderr strings.Builder
	st, err := s.OpenStream(context.Background(), "dev@vps.example", []string{"true"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, st.Stdout())
	if err := st.Wait(); err != nil {
		t.Fatalf("Wait = %v, want nil after a successful exit", err)
	}
}

// A control path too long for sun_path falls back to a private short directory, and to no
// connection sharing when that directory belongs to someone else.
func TestControlPathFallsBackWhenTooLong(t *testing.T) {
	base := t.TempDir()
	socketFallbackBase = base
	short := &SSH{ControlPath: "/c/%C"}
	if got := short.controlPath(); got != "/c/%C" {
		t.Fatalf("short controlPath = %q", got)
	}
	long := &SSH{ControlPath: "/" + strings.Repeat("d", 60) + "/%C"}
	want := filepath.Join(base, "kardus-ssh-"+strconv.Itoa(os.Getuid()), "%C")
	if got := long.controlPath(); got != want {
		t.Fatalf("long controlPath = %q, want %q", got, want)
	}
	if err := os.Chmod(filepath.Dir(want), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := long.controlPath(); got != "none" {
		t.Fatalf("controlPath with a non-private fallback dir = %q, want none", got)
	}
}
