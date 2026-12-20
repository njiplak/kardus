package agent

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ilzam.dev/kardus/internal/xdg"
)

// SessionTracker records active "kardus sh" and "kardus run" processes under
// $XDG_STATE_HOME/kardus/sessions/<box-id>/ so the Layer 2 idle reaper never stops a box
// while an interactive shell or remote command session is open (docs/01 section 8.2).
type SessionTracker struct {
	Paths xdg.Paths
}

func (s *SessionTracker) boxDir(boxID string) string {
	return filepath.Join(s.Paths.StateHome, "kardus", "sessions", boxID)
}

// Acquire registers the current process as an active exec session for boxID and returns a
// release callback that removes the marker file on exit.
func (s *SessionTracker) Acquire(boxID string) func() {
	if s == nil || s.Paths.StateHome == "" {
		return func() {}
	}
	dir := s.boxDir(boxID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	name := strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(nonce[:]) + ".sess"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		return func() {}
	}
	return func() {
		_ = os.Remove(p)
	}
}

// ActiveCount returns the number of live exec sessions for boxID, cleaning stale session
// markers left behind by crashed processes.
func (s *SessionTracker) ActiveCount(boxID string) int {
	if s == nil || s.Paths.StateHome == "" {
		return 0
	}
	dir := s.boxDir(boxID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	active := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sess") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		pidStr, _, _ := strings.Cut(e.Name(), "-")
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			_ = os.Remove(p)
			continue
		}
		if processAlive(pid) {
			active++
		} else {
			_ = os.Remove(p)
		}
	}
	return active
}
