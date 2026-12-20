package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// Creation-time immutable OCI labels (docs/04-cli-and-host-protocol.md section 5.1).
const (
	LabelManaged     = "dev.ilzam.kardus.managed"
	LabelSchema      = "dev.ilzam.kardus.schema"
	LabelOwner       = "dev.ilzam.kardus.owner"
	LabelScope       = "dev.ilzam.kardus.scope"
	LabelProject     = "dev.ilzam.kardus.project"
	LabelProjectID   = "dev.ilzam.kardus.project_id"
	LabelBox         = "dev.ilzam.kardus.box"
	LabelTemplate    = "dev.ilzam.kardus.template"
	LabelImageDigest = "dev.ilzam.kardus.image_digest"
	LabelSpecHash    = "dev.ilzam.kardus.spec_hash"
	LabelCreatedAt   = "dev.ilzam.kardus.created_at"
)

// NetworkHashInput contains the creation-time network fields included in spec_hash.
type NetworkHashInput struct {
	Mode          string   `json:"mode"`
	Allow         []string `json:"allow,omitempty"`
	BlockMetadata bool     `json:"block_metadata"`
	BlockPrivate  bool     `json:"block_private"`
}

// ServiceHashInput contains the creation-time sidecar fields included in spec_hash.
type ServiceHashInput struct {
	Image       string   `json:"image"`
	CPUs        float64  `json:"cpus,omitempty"`
	MemoryBytes int64    `json:"memory_bytes,omitempty"`
	PIDsLimit   int64    `json:"pids_limit,omitempty"`
	Env         []string `json:"env,omitempty"`
}

// SpecHashInput holds ONLY creation-time fields that require container recreation on change.
// Excluded by design: env, env_unset, idle_timeout, on_create, sync.
type SpecHashInput struct {
	Image        string                      `json:"image"`
	CPUs         float64                     `json:"cpus"`
	MemoryBytes  int64                       `json:"memory_bytes"`
	PIDsLimit    int64                       `json:"pids_limit"`
	GPUs         string                      `json:"gpus"`
	ShmSizeBytes int64                       `json:"shm_size_bytes"`
	Ports        []int                       `json:"ports,omitempty"`
	Network      NetworkHashInput            `json:"network"`
	Services     map[string]ServiceHashInput `json:"services,omitempty"`
}

// ComputeSpecHash returns the 12-hex-character SHA-256 hash of canonicalized SpecHashInput JSON.
func ComputeSpecHash(in SpecHashInput) (string, error) {
	canon := in

	if len(in.Ports) > 0 {
		ports := slices.Clone(in.Ports)
		slices.Sort(ports)
		canon.Ports = slices.Compact(ports)
	}
	if len(in.Network.Allow) > 0 {
		allow := slices.Clone(in.Network.Allow)
		slices.Sort(allow)
		canon.Network.Allow = slices.Compact(allow)
	}
	if len(in.Services) > 0 {
		services := make(map[string]ServiceHashInput, len(in.Services))
		for name, svc := range in.Services {
			if len(svc.Env) > 0 {
				env := slices.Clone(svc.Env)
				slices.Sort(env)
				svc.Env = env
			}
			services[name] = svc
		}
		canon.Services = services
	}

	raw, err := json.Marshal(canon)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:12], nil
}
