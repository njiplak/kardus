package transport

import (
	"context"
	"os"
	"path/filepath"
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
	s := &SSH{Binary: fake, ControlPath: filepath.Join(dir, "ctl", "%C")}
	res, err := Output(context.Background(), s, "dev@vps.example:2222", []string{"uname", "-s", "-m"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	joined := strings.Join(args, " ")
	for _, want := range []string{"-o ControlMaster=auto", "-o ControlPath=" + s.ControlPath, "-p 2222", "-T -- dev@vps.example uname -s -m"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh argv %q missing %q", joined, want)
		}
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
	if info, err := os.Stat(filepath.Join(dir, "ctl")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("control dir: %v %v", info, err)
	}

	code, err := s.RunTTY(context.Background(), "homelab", []string{"true"}, TTYOptions{Stdout: &strings.Builder{}})
	if err != nil || code != 3 {
		t.Fatalf("RunTTY = %d, %v", code, err)
	}
	if _, err := s.OpenStream(context.Background(), "-oProxyCommand=sh", []string{"true"}, nil); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("option injection target accepted: %v", err)
	}
}
