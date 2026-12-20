package protocol

import "encoding/json"

// ProtocolRange is the inclusive wire protocol range one side supports.
type ProtocolRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// Negotiate returns the highest protocol version both ranges support.
func Negotiate(a, b ProtocolRange) (int, bool) {
	hi := min(a.Max, b.Max)
	lo := max(a.Min, b.Min)
	if hi < lo {
		return 0, false
	}
	return hi, true
}

// HelloParams are the agent.hello request params.
type HelloParams struct {
	CLIVersion string        `json:"cli_version"`
	Protocol   ProtocolRange `json:"protocol"`
}

// HelloResult is the agent.hello response.
type HelloResult struct {
	AgentVersion string `json:"agent_version"`
	Protocol     int    `json:"protocol"`
	LabelSchema  int    `json:"label_schema"`
	Daemon       bool   `json:"daemon,omitempty"`
}

// HostStats is the Layer 2 host.stats response (docs/04-cli-and-host-protocol.md section 4.2).
type HostStats struct {
	TotalCPUs      float64 `json:"total_cpus"`
	FreeCPUs       float64 `json:"free_cpus"`
	TotalRAMBytes  int64   `json:"total_ram_bytes"`
	FreeRAMBytes   int64   `json:"free_ram_bytes"`
	TotalDiskBytes int64   `json:"total_disk_bytes"`
	FreeDiskBytes  int64   `json:"free_disk_bytes"`
	GPUCount       int     `json:"gpu_count"`
	ActiveBoxes    int     `json:"active_boxes"`
}

// HostPrewarmParams registers template images for background pulling by the Layer 2 daemon.
type HostPrewarmParams struct {
	Images []string `json:"images"`
	// Replace makes Images the whole pre-warm list, so images of removed templates stop
	// being pulled. Without it, Images are added to the list. It is omitted when false,
	// so older host agents with strict decoding still accept plain requests.
	Replace bool `json:"replace,omitempty"`
}

// HostPrewarmResult reports how many images were queued for template pre-warming.
type HostPrewarmResult struct {
	Queued []string `json:"queued"`
}

// HostInfo is the host.info response (docs/04-cli-and-host-protocol.md section 4.2).
type HostInfo struct {
	User                    string   `json:"user"`
	OSID                    string   `json:"os_id"`
	OSVersion               string   `json:"os_version"`
	Kernel                  string   `json:"kernel"`
	Arch                    string   `json:"arch"`
	PodmanVersion           string   `json:"podman_version"`
	Rootless                bool     `json:"rootless"`
	SubUIDCount             int64    `json:"subuid_count"`
	SubGIDCount             int64    `json:"subgid_count"`
	SubIDOverlap            bool     `json:"subid_overlap"`
	SELinux                 string   `json:"selinux"`
	Systemd                 bool     `json:"systemd"`
	Linger                  bool     `json:"linger"`
	CgroupVersion           int      `json:"cgroup_version"`
	CgroupControllers       []string `json:"cgroup_controllers"`
	InotifyMaxUserWatches   int64    `json:"inotify_max_user_watches"`
	InotifyMaxUserInstances int64    `json:"inotify_max_user_instances"`
	CDIGPUs                 []string `json:"cdi_gpus"`
	MissingFirewall         []string `json:"missing_firewall"`
	Warnings                []string `json:"warnings,omitempty"`
}

// BoxListParams filters box.list by owner and, optionally, project_id.
type BoxListParams struct {
	Owner     string `json:"owner"`
	ProjectID string `json:"project_id,omitempty"`
}

// BoxListResult is the box.list response.
type BoxListResult struct {
	Boxes []BoxRecord `json:"boxes"`
}

// NetworkParams is the resolved network policy sent in box.create.
type NetworkParams struct {
	Mode          string   `json:"mode"`
	Allow         []string `json:"allow,omitempty"`
	BlockMetadata bool     `json:"block_metadata"`
	BlockPrivate  bool     `json:"block_private"`
}

// ServiceParams is one resolved sidecar sent in box.create.
type ServiceParams struct {
	Image     string   `json:"image"`
	CPUs      float64  `json:"cpus,omitempty"`
	Memory    string   `json:"memory,omitempty"`
	PIDsLimit int64    `json:"pids_limit,omitempty"`
	Env       []string `json:"env,omitempty"`
}

// BoxCreateParams is the box.create request (docs/04-cli-and-host-protocol.md section 4.3).
// The host agent derives the opaque ID from scope, owner, project_id, and box.
type BoxCreateParams struct {
	Scope          string                   `json:"scope"`
	Owner          string                   `json:"owner"`
	Project        string                   `json:"project"`
	ProjectID      string                   `json:"project_id"`
	Box            string                   `json:"box"`
	Template       string                   `json:"template,omitempty"`
	Image          string                   `json:"image"`
	SpecHash       string                   `json:"spec_hash"`
	CPUs           float64                  `json:"cpus"`
	Memory         string                   `json:"memory"`
	PIDsLimit      int64                    `json:"pids_limit"`
	GPUs           string                   `json:"gpus,omitempty"`
	ShmSize        string                   `json:"shm_size"`
	Ports          []int                    `json:"ports,omitempty"`
	Services       map[string]ServiceParams `json:"services,omitempty"`
	Network        NetworkParams            `json:"network"`
	Shell          string                   `json:"shell,omitempty"`
	Workdir        string                   `json:"workdir,omitempty"`
	IdleTimeout    string                   `json:"idle_timeout,omitempty"`
	AllowUnlimited bool                     `json:"allow_unlimited,omitempty"`
	// Spec is the canonical spec_hash input, stored in the host state file so a later
	// kardus up can print which creation-time fields changed.
	Spec json.RawMessage `json:"spec,omitempty"`
}

// BoxCreateResult is the box.create response.
type BoxCreateResult struct {
	ID             string            `json:"id"`
	Runtime        string            `json:"runtime"`
	Rootless       bool              `json:"rootless"`
	ImageDigest    string            `json:"image_digest"`
	ServiceDigests map[string]string `json:"service_digests,omitempty"`
	Status         string            `json:"status"`
	Volume         string            `json:"volume"`
	Network        string            `json:"network"`
	Ports          map[string]string `json:"ports,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// BoxIDParams addresses one box by opaque ID.
type BoxIDParams struct {
	ID string `json:"id"`
}

// BoxEnvWriteParams carries validated KEY=VALUE lines over the agent stdin channel.
type BoxEnvWriteParams struct {
	ID  string   `json:"id"`
	Env []string `json:"env"`
}

// BoxStartParams is the box.start request.
type BoxStartParams struct {
	ID          string `json:"id"`
	IdleTimeout string `json:"idle_timeout"`
}

// BoxStopParams is the box.stop request.
type BoxStopParams struct {
	ID         string `json:"id"`
	TimeoutSec int    `json:"timeout_sec"`
}

// BoxRemoveParams is the box.remove request.
type BoxRemoveParams struct {
	ID           string `json:"id"`
	RemoveVolume bool   `json:"remove_volume"`
	// RemoveSnapshots also deletes every saved snapshot of the box. It is omitted when
	// false, so older host agents with strict decoding still accept plain requests.
	RemoveSnapshots bool `json:"remove_snapshots,omitempty"`
}

// BoxStateUpdateParams updates mutable host state (docs/04-cli-and-host-protocol.md section 5.3).
type BoxStateUpdateParams struct {
	ID              string  `json:"id"`
	OnCreateDone    *bool   `json:"on_create_done,omitempty"`
	InitialSyncDone *bool   `json:"initial_sync_done,omitempty"`
	IdleTimeout     *string `json:"idle_timeout,omitempty"`
}

// StatusResult reports the status of a box after a lifecycle call.
type StatusResult struct {
	ID     string            `json:"id"`
	Status string            `json:"status"`
	Ports  map[string]string `json:"ports,omitempty"`
}

// BoxRemoveResult is the box.remove response.
type BoxRemoveResult struct {
	StatusResult
	// RemovedSnapshots names the snapshots deleted because of remove_snapshots.
	RemovedSnapshots []string `json:"removed_snapshots,omitempty"`
}

// BoxInspectResult is the box.inspect response. Found is false when no container exists.
type BoxInspectResult struct {
	Found bool      `json:"found"`
	Box   BoxRecord `json:"box"`
}

// BoxRecord is a box summary rebuilt from OCI labels, live status, and the host state file.
type BoxRecord struct {
	ID          string            `json:"id"`
	Scope       string            `json:"scope"`
	Owner       string            `json:"owner"`
	Project     string            `json:"project"`
	ProjectID   string            `json:"project_id"`
	Box         string            `json:"box"`
	Template    string            `json:"template,omitempty"`
	Status      string            `json:"status"`
	ImageDigest string            `json:"image_digest"`
	SpecHash    string            `json:"spec_hash"`
	CreatedAt   string            `json:"created_at"`
	Schema      int               `json:"schema"`
	Ports       map[string]string `json:"ports,omitempty"`
	Volume      string            `json:"volume"`
	Network     string            `json:"network"`
	Services    []string          `json:"services,omitempty"`
	State       *BoxState         `json:"state,omitempty"`
}

// BoxState is the mutable host state file ~/.local/state/kardus/boxes/<id>.json.
type BoxState struct {
	IdleTimeout     string          `json:"idle_timeout"`
	InitialSyncDone bool            `json:"initial_sync_done,omitempty"`
	OnCreateDone    bool            `json:"on_create_done"`
	LastActivity    string          `json:"last_activity,omitempty"`
	UpdatedAt       string          `json:"updated_at,omitempty"`
	Spec            json.RawMessage `json:"spec,omitempty"`
	CreateParams    json.RawMessage `json:"create_params,omitempty"`
}

// BoxSnapshotParams is the Layer 2 box.snapshot request.
type BoxSnapshotParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Force replaces an existing snapshot of the same name. It is omitted when false, so
	// older host agents with strict decoding still accept plain requests.
	Force bool `json:"force,omitempty"`
}

// SnapshotRecord describes one saved snapshot of a box (zero secrets).
type SnapshotRecord struct {
	SnapshotID string `json:"snapshot_id"`
	Name       string `json:"name"`
	CreatedAt  string `json:"created_at"`
	Driver     string `json:"driver"`
}

// BoxSnapshotListResult is the box.snapshot.list response.
type BoxSnapshotListResult struct {
	Snapshots []SnapshotRecord `json:"snapshots"`
}

// BoxSnapshotRemoveParams is the Layer 2 box.snapshot.remove request.
type BoxSnapshotRemoveParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// BoxSnapshotRemoveResult is the box.snapshot.remove response. ImageInUse is true when a
// container (the box after a rollback, or a clone) still runs from the snapshot image:
// the name is gone, and the image layers are freed when that container is removed or
// replaced.
type BoxSnapshotRemoveResult struct {
	Name       string `json:"name"`
	ImageInUse bool   `json:"image_in_use"`
}

// BoxRollbackParams is the Layer 2 box.rollback request.
type BoxRollbackParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// BoxCloneParams is the Layer 2 box.clone request.
type BoxCloneParams struct {
	Source    string `json:"source"`
	Snapshot  string `json:"snapshot,omitempty"`
	TargetBox string `json:"target_box"`
}

// BoxCloneResult is the Layer 2 box.clone response.
type BoxCloneResult struct {
	ID     string            `json:"id"`
	Status string            `json:"status"`
	Ports  map[string]string `json:"ports,omitempty"`
}
