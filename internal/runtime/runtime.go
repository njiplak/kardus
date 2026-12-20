package runtime

import (
	"context"
	"io"

	"ilzam.dev/kardus/internal/protocol"
)

// LabelService marks a sidecar container and names its service. Main box containers
// do not carry it. It extends the creation-time label table in
// docs/04-cli-and-host-protocol.md section 5.1 so box.list can tell sidecars apart.
const LabelService = "dev.ilzam.kardus.service"

// LabelRole marks internal Kardus-managed helper containers (such as the restricted-mode
// egress proxy sidecar) so box.list excludes them from user box/service inventories.
const (
	LabelRole       = "dev.ilzam.kardus.role"
	RoleProxy       = "proxy"
	ProxyListenAddr = "0.0.0.0:3128"
	ProxyAlias      = "kardus-proxy"
	ProxyURL        = "http://kardus-proxy:3128"
	AgentMountPath  = "/run/kardus-bin/kardus"
	// ExecTokenEnv tags the processes of one "kardus run" command so the host agent can
	// stop them after the client disconnects (see ExecOptions.StopOnCancel).
	ExecTokenEnv = "KARDUS_EXEC_ID"
)

// EnvVar is one KEY=VALUE pair loaded from /run/kardus/env.
type EnvVar struct {
	Key   string
	Value string
}

// ExecOptions describes one "podman exec" call made by "kardus agent exec".
type ExecOptions struct {
	Command []string
	TTY     bool
	Workdir string
	// Env is passed as "-e KEY" flags with values only in the podman child environment
	// (docs/02-security-and-os-portability.md section 6).
	Env []EnvVar
	// AgentSocket, when non-empty, sets SSH_AUTH_SOCK inside the container to a relayed
	// tmpfs Unix socket path (trusted internal path, never from /run/kardus/env).
	AgentSocket string
	// StopOnCancel tags the command with ExecTokenEnv and, when ctx ends before the command
	// exits, stops every box process that carries the tag. podman exec leaves the exec'd
	// process running when its own client is killed.
	StopOnCancel bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// Driver manages containers, networks, firewall lifecycle, secrets tmpfs, and exec calls on a host.
type Driver interface {
	Name() string
	// Create creates the box network, volume, sidecars, and main container (not started).
	Create(ctx context.Context, p protocol.BoxCreateParams) (protocol.BoxCreateResult, error)
	// Start runs podman init, installs namespace firewall rules, then podman start for
	// every sidecar and the main container.
	Start(ctx context.Context, id string, network protocol.NetworkParams) (protocol.StatusResult, error)
	Stop(ctx context.Context, id string, timeoutSec int) error
	Remove(ctx context.Context, id string, removeVolume bool) error
	List(ctx context.Context, owner, projectID string) ([]protocol.BoxRecord, error)
	// Inspect returns found=false when the main container does not exist.
	Inspect(ctx context.Context, id string) (protocol.BoxRecord, bool, error)
	WriteEnv(ctx context.Context, id string, lines []string) error
	ReadEnv(ctx context.Context, id string) ([]EnvVar, error)
	// Exec runs a command in the main container and returns its exit code.
	Exec(ctx context.Context, id string, opts ExecOptions) (int, error)
	// FirewallMissing lists running Kardus containers without namespace firewall rules.
	FirewallMissing(ctx context.Context) ([]string, error)
	// Layer 2 operations: snapshots, rollback, clone, idle inspection, and image pre-warming.
	Snapshot(ctx context.Context, id, snapName, snapDir string, force bool) (protocol.SnapshotRecord, error)
	ListSnapshots(ctx context.Context, id, snapDir string) ([]protocol.SnapshotRecord, error)
	RemoveSnapshot(ctx context.Context, id, snapName, snapDir string) (protocol.BoxSnapshotRemoveResult, error)
	// RemoveSnapshots deletes every snapshot of box id and returns their names.
	RemoveSnapshots(ctx context.Context, id, snapDir string) ([]string, error)
	Rollback(ctx context.Context, id, snapName, snapDir string, createReq protocol.BoxCreateParams) (protocol.StatusResult, error)
	Clone(ctx context.Context, sourceID, snapName, targetBox, snapDir string, sourceCreate protocol.BoxCreateParams) (protocol.BoxCloneResult, error)
	ListProcesses(ctx context.Context, id string) ([]string, error)
	TmuxClientCount(ctx context.Context, id string) (int, error)
	PullImage(ctx context.Context, ref string) error
}
