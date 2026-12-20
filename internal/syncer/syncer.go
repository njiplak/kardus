package syncer

import (
	"context"

	"ilzam.dev/kardus/internal/config"
)

// Provider moves source code (git-remote-kardus) or build artifacts (safe tar stream)
// between the workstation and a box workspace.
type Provider interface {
	Push(ctx context.Context, box *config.ResolvedBox, localDir string) error
	Pull(ctx context.Context, box *config.ResolvedBox, remotePath, localDir string) error
}
