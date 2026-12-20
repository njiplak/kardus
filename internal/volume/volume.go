package volume

import (
	"context"

	"ilzam.dev/kardus/internal/protocol"
)

// Store manages per-box /workspace volumes (Layer 1) and snapshots/clones (Layer 2+).
type Store interface {
	Ensure(ctx context.Context, name string, labels map[string]string) error
	Remove(ctx context.Context, name string) error
	Snapshot(ctx context.Context, boxID, snapName string) (protocol.SnapshotRecord, error)
	ListSnapshots(ctx context.Context, boxID string) ([]protocol.SnapshotRecord, error)
	Rollback(ctx context.Context, boxID, snapName string) error
	Clone(ctx context.Context, sourceBoxID, snapName, targetBox string) (protocol.BoxCloneResult, error)
}
