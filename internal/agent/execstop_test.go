package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"ilzam.dev/kardus/internal/runtime"
)

func TestTaggedPIDsMatchesExactToken(t *testing.T) {
	root := t.TempDir()
	for pid, environ := range map[string]string{
		"10":   "PATH=/bin\x00" + runtime.ExecTokenEnv + "=tok\x00",
		"11":   runtime.ExecTokenEnv + "=tok-other\x00",
		"12":   "X=" + runtime.ExecTokenEnv + "=tok\x00",
		"self": runtime.ExecTokenEnv + "=tok\x00",
	} {
		if err := os.MkdirAll(filepath.Join(root, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, pid, "environ"), []byte(environ), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := taggedPIDs(root, "tok"); !slices.Equal(got, []int{10}) {
		t.Fatalf("taggedPIDs = %v, want [10]", got)
	}
}

// An interrupted kardus run must not leave its command running in the box (bug_findings R2).
func TestStopTaggedStopsOnlyTaggedProcesses(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	start := func(env ...string) *exec.Cmd {
		cmd := exec.Command("sleep", "60")
		cmd.Env = append(os.Environ(), env...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	tagged := start(runtime.ExecTokenEnv + "=tok")
	other := start()
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })

	done := make(chan error, 1)
	go func() { done <- tagged.Wait() }()
	StopTagged("/proc", "tok", 2*time.Second)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("tagged process still runs after StopTagged")
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("StopTagged stopped an untagged process: %v", err)
	}
}
