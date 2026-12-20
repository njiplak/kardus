package volume

import "context"

// SnapshotRecord describes a saved box snapshot (Layer 2+).
type SnapshotRecord struct {
	ID        string
	Name      string
	CreatedAt string
	Driver    string
}

// Store manages per-box /workspace volumes (Layer 1) and snapshots/clones (Layer 2+).
type Store interface {
	Ensure(ctx context.Context, name string, labels map[string]string) error
	Remove(ctx context.Context, name string) error
	Snapshot(ctx context.Context, boxID, snapName string) (SnapshotRecord, error)
	ListSnapshots(ctx context.Context, boxID string) ([]SnapshotRecord, error)
	Rollback(ctx context.Context, boxID, snapName string) error
	Clone(ctx context.Context, sourceBoxID, snapName, targetBoxID string) error
}
