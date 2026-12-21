package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/xdg"
)

// Prewarmer keeps template OCI images pulled in the background inside the Layer 2 daemon
// so new boxes start quickly (docs/01-architecture.md section 8.2).
type Prewarmer struct {
	Paths    xdg.Paths
	Driver   runtime.Driver
	Interval time.Duration
	Log      *slog.Logger

	mu         sync.Mutex
	trigger    chan struct{}
	cancelPull context.CancelFunc
}

type prewarmFile struct {
	Images []string `json:"images"`
}

func (p *Prewarmer) filePath() string {
	return filepath.Join(p.Paths.StateHome, "kardus", "prewarm.json")
}

// Register validates template images and merges them into prewarm.json, or with replace
// makes them the whole list, then nudges the pull loop. Images pulled earlier stay in
// local storage.
func (p *Prewarmer) Register(images []string, replace bool) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	prev := p.loadLocked()
	var cur []string
	if !replace {
		cur = prev
	}
	set := make(map[string]struct{}, len(cur)+len(images))
	for _, img := range cur {
		set[img] = struct{}{}
	}
	for _, raw := range images {
		_, norm, err := spec.ValidateImageRef(raw)
		if err != nil {
			return nil, err
		}
		set[norm] = struct{}{}
	}
	all := make([]string, 0, len(set))
	for img := range set {
		all = append(all, img)
	}
	slices.Sort(all)
	if err := p.saveLocked(all); err != nil {
		return nil, err
	}
	if !slices.Equal(prev, all) {
		if p.cancelPull != nil {
			p.cancelPull()
		}
		if p.trigger != nil {
			select {
			case p.trigger <- struct{}{}:
			default:
			}
		}
	}
	return all, nil
}

// PullAll pulls every registered template image once.
func (p *Prewarmer) PullAll(ctx context.Context) {
	if p.Driver == nil {
		return
	}
	p.mu.Lock()
	imgs := p.loadLocked()
	p.mu.Unlock()
	for _, img := range imgs {
		if ctx.Err() != nil {
			return
		}
		if err := p.Driver.PullImage(ctx, img); err != nil {
			if ctx.Err() != nil {
				return
			}
			if p.Log != nil {
				p.Log.Warn("template pre-warm pull failed", "image", img, "err", err)
			}
		}
	}
}

func (p *Prewarmer) runPass(ctx context.Context) {
	passCtx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	p.cancelPull = cancel
	p.mu.Unlock()

	p.PullAll(passCtx)

	p.mu.Lock()
	p.cancelPull = nil
	p.mu.Unlock()
	cancel()
}

// Run periodically pulls registered template images until ctx ends.
func (p *Prewarmer) Run(ctx context.Context) {
	p.mu.Lock()
	if p.trigger == nil {
		p.trigger = make(chan struct{}, 1)
	}
	trig := p.trigger
	p.mu.Unlock()

	interval := p.Interval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	p.runPass(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-trig:
			p.runPass(ctx)
		case <-ticker.C:
			p.runPass(ctx)
		}
	}
}

func (p *Prewarmer) loadLocked() []string {
	if p.Paths.StateHome == "" {
		return nil
	}
	raw, err := os.ReadFile(p.filePath())
	if err != nil {
		return nil
	}
	var pf prewarmFile
	if json.Unmarshal(raw, &pf) != nil {
		return nil
	}
	return pf.Images
}

func (p *Prewarmer) saveLocked(images []string) error {
	if p.Paths.StateHome == "" {
		return nil
	}
	path := p.filePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(prewarmFile{Images: images}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
