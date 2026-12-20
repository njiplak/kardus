package agent

import (
	"context"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"ilzam.dev/kardus/internal/runtime"
)

// IdleReaper implements the Layer 2 opt-in idle box reaper (docs/01-architecture.md section 8.2).
// A box is stopped ONLY when idle_timeout > 0 and all three conditions hold continuously
// for the full timeout:
//  1. No tmux client is attached.
//  2. No kardus sh or kardus run session is open.
//  3. Only init, tmux, and idle shells run inside the container.
type IdleReaper struct {
	Driver   runtime.Driver
	State    *StateStore
	Sessions *SessionTracker
	Interval time.Duration
	Now      func() time.Time
	Log      *slog.Logger

	mu        sync.Mutex
	idleSince map[string]time.Time
}

var idleProcessNames = map[string]struct{}{
	"catatonit":    {},
	"podman-init":  {}, // the --init process of every Kardus box
	"tini":         {},
	"dumb-init":    {},
	"init":         {},
	"sleep":        {},
	"tmux":         {},
	"tmux: server": {},
	"tmux: client": {},
	"sh":           {},
	"bash":         {},
	"zsh":          {},
	"fish":         {},
	"ash":          {},
	"dash":         {},
}

func (r *IdleReaper) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run executes Sweep periodically until ctx is cancelled.
func (r *IdleReaper) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if reaped, err := r.Sweep(ctx); err != nil && r.Log != nil {
				r.Log.Warn("idle reaper sweep error", "err", err)
			} else if len(reaped) > 0 && r.Log != nil {
				r.Log.Info("reaped idle boxes", "boxes", reaped)
			}
		}
	}
}

// Sweep inspects every box with a stored host state file and stops any box that has
// satisfied all three idle conditions for at least its configured idle_timeout.
func (r *IdleReaper) Sweep(ctx context.Context) ([]string, error) {
	if r.Driver == nil || r.State == nil {
		return nil, nil
	}
	ids, err := r.State.ListIDs()
	if err != nil {
		return nil, err
	}
	now := r.now()

	r.mu.Lock()
	if r.idleSince == nil {
		r.idleSince = map[string]time.Time{}
	}
	r.mu.Unlock()

	var reaped []string
	for _, id := range ids {
		st, err := r.State.Load(id)
		if err != nil || st == nil {
			continue
		}
		timeout, ok := parsePositiveDuration(st.IdleTimeout)
		if !ok {
			// Opt-in only: idle_timeout == 0 never reaps.
			r.clearIdle(id)
			continue
		}
		rec, found, err := r.Driver.Inspect(ctx, id)
		if err != nil || !found || rec.Status != "running" {
			r.clearIdle(id)
			continue
		}

		idle := r.isBoxIdle(ctx, id)
		if !idle {
			r.clearIdle(id)
			st.LastActivity = now.UTC().Format(time.RFC3339)
			st.UpdatedAt = st.LastActivity
			_ = r.State.Save(id, *st)
			continue
		}

		since := r.markOrGetIdle(id, now)
		if now.Sub(since) >= timeout {
			if err := r.Driver.Stop(ctx, id, 10); err != nil {
				if r.Log != nil {
					r.Log.Warn("failed to stop idle box", "box", id, "err", err)
				}
				continue
			}
			r.clearIdle(id)
			reaped = append(reaped, id)
		}
	}
	return reaped, nil
}

func (r *IdleReaper) isBoxIdle(ctx context.Context, id string) bool {
	// Condition 2: no kardus sh or kardus run session open.
	if r.Sessions != nil && r.Sessions.ActiveCount(id) > 0 {
		return false
	}
	// Condition 3: only init, tmux, and idle shells running (fail safe on error).
	procs, err := r.Driver.ListProcesses(ctx, id)
	if err != nil || len(procs) == 0 || !onlyIdleProcesses(procs) {
		return false
	}
	// Condition 1: no tmux client attached (fail safe on error). Ask tmux only when a tmux
	// process runs, so images without tmux do not log a failed exec every sweep.
	if slices.ContainsFunc(procs, func(p string) bool { return strings.HasPrefix(strings.TrimSpace(p), "tmux") }) {
		clients, err := r.Driver.TmuxClientCount(ctx, id)
		if err != nil || clients > 0 {
			return false
		}
	}
	return true
}

func onlyIdleProcesses(procs []string) bool {
	for _, raw := range procs {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		// Strip login shell leading '-' (e.g. "-bash") and path prefix (e.g. "/bin/bash").
		p = strings.TrimPrefix(p, "-")
		if !strings.HasPrefix(p, "tmux:") {
			p = path.Base(p)
		}
		if _, ok := idleProcessNames[p]; !ok {
			return false
		}
	}
	return true
}

func (r *IdleReaper) markOrGetIdle(id string, now time.Time) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if since, ok := r.idleSince[id]; ok {
		return since
	}
	r.idleSince[id] = now
	return now
}

func (r *IdleReaper) clearIdle(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.idleSince, id)
}

func parsePositiveDuration(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}
