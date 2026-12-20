package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"ilzam.dev/kardus/internal/runtime"
)

// StopTagged runs on the host under "podman unshare" ("kardus agent exec-stop"). It stops
// every process whose environment carries runtime.ExecTokenEnv=token: SIGTERM first,
// SIGKILL after grace. podman exec does not stop the exec'd process when its client dies,
// so the host agent calls this after a kardus run client disconnects or is interrupted.
func StopTagged(procRoot, token string, grace time.Duration) {
	termed := map[int]bool{}
	deadline := time.Now().Add(grace)
	for {
		pids := taggedPIDs(procRoot, token)
		if len(pids) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, pid := range pids {
				signalPID(pid, os.Kill)
			}
			return
		}
		// Rescan each round so children started after the first scan are stopped too.
		for _, pid := range pids {
			if !termed[pid] {
				signalPID(pid, syscall.SIGTERM)
				termed[pid] = true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func signalPID(pid int, sig os.Signal) {
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Signal(sig)
	}
}

// taggedPIDs lists the PIDs under procRoot whose environ holds ExecTokenEnv=token.
func taggedPIDs(procRoot, token string) []int {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	want := []byte(runtime.ExecTokenEnv + "=" + token)
	self := os.Getpid()
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		environ, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "environ"))
		if err != nil {
			continue
		}
		for kv := range bytes.SplitSeq(environ, []byte{0}) {
			if bytes.Equal(kv, want) {
				pids = append(pids, pid)
				break
			}
		}
	}
	return pids
}
