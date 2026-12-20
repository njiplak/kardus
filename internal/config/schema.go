package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// GPURequest represents a box's GPU allocation: "0", a positive integer string, or "all".
type GPURequest string

func (g *GPURequest) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return spec.UsageError("gpus must be a non-negative integer or \"all\"", nil)
	}
	val := strings.TrimSpace(node.Value)
	if val == "" || val == "0" {
		*g = "0"
		return nil
	}
	if val == "all" {
		*g = "all"
		return nil
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return spec.UsageError(fmt.Sprintf("invalid gpus value %q: must be a non-negative integer or \"all\"", val), nil)
	}
	*g = GPURequest(strconv.Itoa(n))
	return nil
}

// DurationString parses "0", 0, or a Go duration string (for example "45m") and validates non-negative values.
type DurationString string

func (d *DurationString) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return spec.UsageError("idle_timeout must be 0 or a duration string such as \"45m\"", nil)
	}
	val := strings.TrimSpace(node.Value)
	if val == "" || val == "0" {
		*d = "0"
		return nil
	}
	dur, err := time.ParseDuration(val)
	if err != nil || dur < 0 {
		return spec.UsageError(fmt.Sprintf("invalid idle_timeout %q", val), err)
	}
	*d = DurationString(val)
	return nil
}

func (d DurationString) Duration() (time.Duration, error) {
	if d == "" || d == "0" {
		return 0, nil
	}
	return time.ParseDuration(string(d))
}

// GlobalManifest represents ~/.config/kardus/kardus.yml.
type GlobalManifest struct {
	Version   int                     `yaml:"version"`
	Owner     string                  `yaml:"owner,omitempty"`
	Defaults  DefaultsConfig          `yaml:"defaults,omitempty"`
	MCP       MCPConfig               `yaml:"mcp,omitempty"`
	Hosts     map[string]HostConfig   `yaml:"hosts,omitempty"`
	Templates map[string]TemplateSpec `yaml:"templates,omitempty"`
	Boxes     map[string]BoxSpec      `yaml:"boxes,omitempty"`
}

// ProjectManifest represents ./kardus.yml (semi-trusted repository manifest).
type ProjectManifest struct {
	Version   int                     `yaml:"version"`
	Project   string                  `yaml:"project,omitempty"`
	Templates map[string]TemplateSpec `yaml:"templates,omitempty"`
	Boxes     map[string]BoxSpec      `yaml:"boxes,omitempty"`
}

// LocalManifest represents ./kardus.local.yml (gitignored workstation override).
type LocalManifest struct {
	Version   int                     `yaml:"version"`
	Templates map[string]TemplateSpec `yaml:"templates,omitempty"`
	Boxes     map[string]BoxSpec      `yaml:"boxes,omitempty"`
}

type DefaultsConfig struct {
	Host        *string         `yaml:"host,omitempty"`
	Runtime     *string         `yaml:"runtime,omitempty"`
	IdleTimeout *DurationString `yaml:"idle_timeout,omitempty"`
	CPUs        *float64        `yaml:"cpus,omitempty"`
	Memory      *string         `yaml:"memory,omitempty"`
	PIDsLimit   *int64          `yaml:"pids_limit,omitempty"`
	ShmSize     *string         `yaml:"shm_size,omitempty"`
	Network     *NetworkSpec    `yaml:"network,omitempty"`
	Sync        *SyncSpec       `yaml:"sync,omitempty"`
}

type MCPConfig struct {
	AllowedHosts   []string `yaml:"allowed_hosts,omitempty"`
	AllowedActions []string `yaml:"allowed_actions,omitempty"`
	ForwardAgent   *bool    `yaml:"forward_agent,omitempty"`
}

type HostConfig struct {
	SSH     string     `yaml:"ssh"`
	Tags    []string   `yaml:"tags,omitempty"`
	Runtime string     `yaml:"runtime,omitempty"`
	Policy  HostPolicy `yaml:"policy,omitempty"`
}

type HostPolicy struct {
	MaxCPUs           *float64 `yaml:"max_cpus,omitempty"`
	MaxMemory         *string  `yaml:"max_memory,omitempty"`
	MaxPIDs           *int64   `yaml:"max_pids,omitempty"`
	AllowGPU          bool     `yaml:"allow_gpu,omitempty"`
	AllowPublicExpose bool     `yaml:"allow_public_expose,omitempty"`
	AllowForwardAgent bool     `yaml:"allow_forward_agent,omitempty"`
	AllowedRegistries []string `yaml:"allowed_registries,omitempty"`
}

type TemplateSpec struct {
	Extends     *string                `yaml:"extends,omitempty"`
	Image       *string                `yaml:"image,omitempty"`
	Shell       *string                `yaml:"shell,omitempty"`
	Workdir     *string                `yaml:"workdir,omitempty"`
	CPUs        *float64               `yaml:"cpus,omitempty"`
	Memory      *string                `yaml:"memory,omitempty"`
	PIDsLimit   *int64                 `yaml:"pids_limit,omitempty"`
	GPUs        *GPURequest            `yaml:"gpus,omitempty"`
	ShmSize     *string                `yaml:"shm_size,omitempty"`
	IdleTimeout *DurationString        `yaml:"idle_timeout,omitempty"`
	Ports       []int                  `yaml:"ports,omitempty"`
	PortsUnset  []int                  `yaml:"ports_unset,omitempty"`
	Services    map[string]ServiceSpec `yaml:"services,omitempty"`
	Network     *NetworkSpec           `yaml:"network,omitempty"`
	Sync        *SyncSpec              `yaml:"sync,omitempty"`
	Env         []string               `yaml:"env,omitempty"`
	EnvUnset    []string               `yaml:"env_unset,omitempty"`
	OnCreate    []string               `yaml:"on_create,omitempty"`
}

type BoxSpec struct {
	Template    *string                `yaml:"template,omitempty"`
	Image       *string                `yaml:"image,omitempty"`
	Shell       *string                `yaml:"shell,omitempty"`
	Workdir     *string                `yaml:"workdir,omitempty"`
	Host        *string                `yaml:"host,omitempty"`
	Need        []string               `yaml:"need,omitempty"`
	NeedSet     bool                   `yaml:"-"`
	CPUs        *float64               `yaml:"cpus,omitempty"`
	Memory      *string                `yaml:"memory,omitempty"`
	PIDsLimit   *int64                 `yaml:"pids_limit,omitempty"`
	GPUs        *GPURequest            `yaml:"gpus,omitempty"`
	ShmSize     *string                `yaml:"shm_size,omitempty"`
	IdleTimeout *DurationString        `yaml:"idle_timeout,omitempty"`
	Ports       []int                  `yaml:"ports,omitempty"`
	PortsUnset  []int                  `yaml:"ports_unset,omitempty"`
	Services    map[string]ServiceSpec `yaml:"services,omitempty"`
	Network     *NetworkSpec           `yaml:"network,omitempty"`
	Sync        *SyncSpec              `yaml:"sync,omitempty"`
	Env         []string               `yaml:"env,omitempty"`
	EnvUnset    []string               `yaml:"env_unset,omitempty"`
	EnvFile     *string                `yaml:"env_file,omitempty"`
	OnCreate    []string               `yaml:"on_create,omitempty"`
	OnCreateSet bool                   `yaml:"-"`
}

type ServiceSpec struct {
	Image     *string  `yaml:"image,omitempty"`
	CPUs      *float64 `yaml:"cpus,omitempty"`
	Memory    *string  `yaml:"memory,omitempty"`
	PIDsLimit *int64   `yaml:"pids_limit,omitempty"`
	Env       []string `yaml:"env,omitempty"`
}

type NetworkSpec struct {
	Mode          *string  `yaml:"mode,omitempty"`
	Allow         []string `yaml:"allow,omitempty"`
	BlockMetadata *bool    `yaml:"block_metadata,omitempty"`
	BlockPrivate  *bool    `yaml:"block_private,omitempty"`
}

type SyncSpec struct {
	Mode         *string  `yaml:"mode,omitempty"`
	BranchPrefix *string  `yaml:"branch_prefix,omitempty"`
	Exclude      []string `yaml:"exclude,omitempty"`
	ExcludeSet   bool     `yaml:"-"`
}
