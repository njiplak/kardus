package scheduler

import (
	"context"

	"ilzam.dev/kardus/internal/config"
)

// Placement records the target host chosen for a box.
type Placement struct {
	HostName string
	Host     config.HostConfig
	Cached   bool
}

// Scheduler resolves the target host from explicit host config, need tags,
// local placement cache (Layer 1), or live host.stats (Layer 2).
type Scheduler interface {
	SelectHost(ctx context.Context, box *config.ResolvedBox, hosts map[string]config.HostConfig) (Placement, error)
}
