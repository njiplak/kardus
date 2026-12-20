package runtime

import (
	"context"
	"io"
)

// CreateSpec defines the container parameters handed to a RuntimeDriver on the host.
type CreateSpec struct {
	ID            string
	Image         string
	VolumeName    string
	NetworkName   string
	CPUs          float64
	MemoryBytes   int64
	PIDsLimit     int64
	GPUs          string
	ShmSizeBytes  int64
	Ports         []int
	Labels        map[string]string
	Shell         string
	Workdir       string
	NetworkMode   string
	BlockMetadata bool
	BlockPrivate  bool
}

// BoxRecord summarizes container state reconstructed from OCI labels and runtime inspection.
type BoxRecord struct {
	ID          string
	Status      string
	ImageDigest string
	Ports       map[int]string
	Labels      map[string]string
}

// Driver manages containers, networks, firewall lifecycle, secrets tmpfs, and exec calls on a host.
type Driver interface {
	Name() string
	Create(ctx context.Context, spec CreateSpec) (BoxRecord, error)
	Start(ctx context.Context, id string) (BoxRecord, error)
	Stop(ctx context.Context, id string, timeoutSec int) error
	Remove(ctx context.Context, id string) error
	List(ctx context.Context, owner string) ([]BoxRecord, error)
	Inspect(ctx context.Context, id string) (BoxRecord, error)
	WriteEnv(ctx context.Context, id string, content io.Reader) error
}
