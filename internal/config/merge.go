package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docker/go-units"

	"ilzam.dev/kardus/internal/spec"
)

// CLIOverrides holds command-line flag overrides (highest precedence).
type CLIOverrides struct {
	Host   string
	CPUs   *float64
	Memory string
	Image  string
	Env    []string
}

// EnvBinding represents one resolved environment variable entry for /run/kardus/env.
type EnvBinding struct {
	Key      string
	Value    string
	HasValue bool // false means resolve value from workstation environment at runtime
}

// ResolvedService is a fully validated Layer 1 sidecar definition.
type ResolvedService struct {
	Name        string
	Image       string
	ImageDomain string
	CPUs        float64
	Memory      string
	MemoryBytes int64
	PIDsLimit   int64
	Env         []EnvBinding // Always HasValue == true in Layer 1
}

// ResolvedNetwork is the merged network policy for one box.
type ResolvedNetwork struct {
	Mode          string
	Allow         []string
	BlockMetadata bool
	BlockPrivate  bool
}

// ResolvedSync is the merged sync configuration for one box.
type ResolvedSync struct {
	Mode         string
	BranchPrefix string
	Exclude      []string
}

// TrustRequirements lists bare env names and network.allow domains requested by ./kardus.yml.
type TrustRequirements struct {
	RepoPath     string
	EnvNames     []string
	NetworkAllow []string
}

// ResolvedBox is the complete merged, validated configuration for a single box.
type ResolvedBox struct {
	Identity     spec.Identity
	Template     string
	Host         string
	Need         []string
	Runtime      string
	Image        string
	ImageDomain  string
	Shell        string
	Workdir      string
	CPUs         float64
	Memory       string
	MemoryBytes  int64
	PIDsLimit    int64
	GPUs         string
	ShmSize      string
	ShmSizeBytes int64
	IdleTimeout  time.Duration
	Ports        []int
	Services     map[string]ResolvedService
	Network      ResolvedNetwork
	Sync         ResolvedSync
	Env          []EnvBinding
	EnvFile      string
	OnCreate     []string
	Trust        TrustRequirements
	SpecHash     string
}

type sourceKind int

const (
	sourceBuiltin sourceKind = iota
	sourceGlobal
	sourceProject
	sourceLocal
	sourceEnv
	sourceCLI
)

type boxBuilder struct {
	template    string
	host        string
	need        []string
	runtime     string
	image       string
	shell       string
	workdir     string
	cpus        float64
	memory      string
	pidsLimit   int64
	gpus        string
	shmSize     string
	idleTimeout DurationString
	ports       map[int]struct{}
	services    map[string]ServiceSpec
	networkMode string
	allowSet    map[string]struct{}
	blockMeta   bool
	blockPriv   bool
	syncMode    string
	branchPref  string
	syncExclude []string
	envMap      map[string]EnvBinding
	envOrder    []string
	envFile     string
	onCreate    []string

	projectBareEnv map[string]struct{}
	projectAllow   map[string]struct{}
}

func newBuiltinBuilder() *boxBuilder {
	return &boxBuilder{
		runtime:        "podman",
		shell:          "/bin/bash",
		workdir:        "/workspace",
		cpus:           2,
		memory:         "4g",
		pidsLimit:      512,
		gpus:           "0",
		shmSize:        "64m",
		idleTimeout:    "0",
		ports:          make(map[int]struct{}),
		services:       make(map[string]ServiceSpec),
		networkMode:    spec.NetworkBridge,
		allowSet:       make(map[string]struct{}),
		blockMeta:      true,
		blockPriv:      true,
		syncMode:       "git",
		branchPref:     "ai/",
		syncExclude:    []string{".git", "node_modules", ".venv", "dist"},
		envMap:         make(map[string]EnvBinding),
		projectBareEnv: make(map[string]struct{}),
		projectAllow:   make(map[string]struct{}),
	}
}

func (b *boxBuilder) applyDefaults(d DefaultsConfig) error {
	if d.Host != nil {
		b.host = *d.Host
	}
	if d.Runtime != nil {
		b.runtime = *d.Runtime
	}
	if d.IdleTimeout != nil {
		b.idleTimeout = *d.IdleTimeout
	}
	if d.CPUs != nil {
		b.cpus = *d.CPUs
	}
	if d.Memory != nil {
		b.memory = *d.Memory
	}
	if d.PIDsLimit != nil {
		b.pidsLimit = *d.PIDsLimit
	}
	if d.ShmSize != nil {
		b.shmSize = *d.ShmSize
	}
	if d.Network != nil {
		if err := b.applyNetwork(*d.Network, sourceGlobal); err != nil {
			return err
		}
	}
	if d.Sync != nil {
		b.applySync(*d.Sync)
	}
	return nil
}

func (b *boxBuilder) applyTemplate(t TemplateSpec, src sourceKind) error {
	if t.Image != nil {
		b.image = *t.Image
	}
	if t.Shell != nil {
		b.shell = *t.Shell
	}
	if t.Workdir != nil {
		b.workdir = *t.Workdir
	}
	if t.CPUs != nil {
		b.cpus = *t.CPUs
	}
	if t.Memory != nil {
		b.memory = *t.Memory
	}
	if t.PIDsLimit != nil {
		b.pidsLimit = *t.PIDsLimit
	}
	if t.GPUs != nil {
		b.gpus = string(*t.GPUs)
	}
	if t.ShmSize != nil {
		b.shmSize = *t.ShmSize
	}
	if t.IdleTimeout != nil {
		b.idleTimeout = *t.IdleTimeout
	}
	if err := b.applyPorts(t.Ports, t.PortsUnset); err != nil {
		return err
	}
	b.applyServices(t.Services)
	if t.Network != nil {
		if err := b.applyNetwork(*t.Network, src); err != nil {
			return err
		}
	}
	if t.Sync != nil {
		b.applySync(*t.Sync)
	}
	if err := b.applyEnv(t.Env, t.EnvUnset, src); err != nil {
		return err
	}
	if len(t.OnCreate) > 0 {
		b.onCreate = slices.Clone(t.OnCreate)
	}
	return nil
}

func (b *boxBuilder) applyBox(box BoxSpec, src sourceKind) error {
	if box.Template != nil {
		b.template = *box.Template
	}
	if box.Image != nil {
		b.image = *box.Image
	}
	if box.Shell != nil {
		b.shell = *box.Shell
	}
	if box.Workdir != nil {
		b.workdir = *box.Workdir
	}
	if box.Host != nil {
		if src == sourceProject {
			return spec.PolicyError("project manifest cannot set boxes.<name>.host", nil)
		}
		b.host = *box.Host
	}
	if box.NeedSet || len(box.Need) > 0 {
		b.need = slices.Clone(box.Need)
	}
	if box.CPUs != nil {
		b.cpus = *box.CPUs
	}
	if box.Memory != nil {
		b.memory = *box.Memory
	}
	if box.PIDsLimit != nil {
		b.pidsLimit = *box.PIDsLimit
	}
	if box.GPUs != nil {
		b.gpus = string(*box.GPUs)
	}
	if box.ShmSize != nil {
		b.shmSize = *box.ShmSize
	}
	if box.IdleTimeout != nil {
		b.idleTimeout = *box.IdleTimeout
	}
	if err := b.applyPorts(box.Ports, box.PortsUnset); err != nil {
		return err
	}
	b.applyServices(box.Services)
	if box.Network != nil {
		if err := b.applyNetwork(*box.Network, src); err != nil {
			return err
		}
	}
	if box.Sync != nil {
		b.applySync(*box.Sync)
	}
	if err := b.applyEnv(box.Env, box.EnvUnset, src); err != nil {
		return err
	}
	if box.EnvFile != nil {
		if src == sourceProject {
			return spec.PolicyError("project manifest cannot set boxes.<name>.env_file", nil)
		}
		b.envFile = *box.EnvFile
	}
	if box.OnCreateSet || len(box.OnCreate) > 0 {
		b.onCreate = slices.Clone(box.OnCreate)
	}
	return nil
}

func (b *boxBuilder) applyNetwork(n NetworkSpec, src sourceKind) error {
	if n.Mode != nil {
		newMode := *n.Mode
		newRank, ok := spec.NetworkModeRank(newMode)
		if !ok {
			return spec.UsageError(fmt.Sprintf("invalid network.mode %q: must be bridge, restricted, or none", newMode), nil)
		}
		if src == sourceProject {
			curRank, _ := spec.NetworkModeRank(b.networkMode)
			if newRank < curRank {
				return spec.PolicyError(
					fmt.Sprintf("project manifest cannot loosen network.mode from %q to %q", b.networkMode, newMode),
					nil,
				)
			}
		}
		b.networkMode = newMode
	}
	for _, entry := range n.Allow {
		if err := spec.ValidateNetworkAllowEntry(entry); err != nil {
			return err
		}
		b.allowSet[entry] = struct{}{}
		if src == sourceProject {
			b.projectAllow[entry] = struct{}{}
		}
	}
	if n.BlockMetadata != nil {
		if src == sourceProject && !*n.BlockMetadata {
			return spec.PolicyError("project manifest cannot set network.block_metadata: false", nil)
		}
		b.blockMeta = *n.BlockMetadata
	}
	if n.BlockPrivate != nil {
		if src == sourceProject && !*n.BlockPrivate {
			return spec.PolicyError("project manifest cannot set network.block_private: false", nil)
		}
		b.blockPriv = *n.BlockPrivate
	}
	return nil
}

func (b *boxBuilder) applySync(s SyncSpec) {
	if s.Mode != nil {
		b.syncMode = *s.Mode
	}
	if s.BranchPrefix != nil {
		b.branchPref = *s.BranchPrefix
	}
	if s.ExcludeSet || len(s.Exclude) > 0 {
		b.syncExclude = slices.Clone(s.Exclude)
	}
}

func (b *boxBuilder) applyPorts(ports []int, unset []int) error {
	for _, p := range ports {
		if err := spec.ValidatePort(p); err != nil {
			return err
		}
		b.ports[p] = struct{}{}
	}
	for _, p := range unset {
		delete(b.ports, p)
	}
	return nil
}

func (b *boxBuilder) applyServices(svcs map[string]ServiceSpec) {
	for name, incoming := range svcs {
		cur, exists := b.services[name]
		if !exists {
			b.services[name] = ServiceSpec{
				Image:     incoming.Image,
				CPUs:      incoming.CPUs,
				Memory:    incoming.Memory,
				PIDsLimit: incoming.PIDsLimit,
				Env:       slices.Clone(incoming.Env),
			}
			continue
		}
		if incoming.Image != nil {
			cur.Image = incoming.Image
		}
		if incoming.CPUs != nil {
			cur.CPUs = incoming.CPUs
		}
		if incoming.Memory != nil {
			cur.Memory = incoming.Memory
		}
		if incoming.PIDsLimit != nil {
			cur.PIDsLimit = incoming.PIDsLimit
		}
		if len(incoming.Env) > 0 {
			cur.Env = mergeLiteralEnvSlice(cur.Env, incoming.Env)
		}
		b.services[name] = cur
	}
}

func mergeLiteralEnvSlice(base, incoming []string) []string {
	idx := make(map[string]int, len(base))
	out := make([]string, 0, len(base)+len(incoming))
	for _, e := range base {
		k, _, _ := strings.Cut(e, "=")
		idx[k] = len(out)
		out = append(out, e)
	}
	for _, e := range incoming {
		k, _, _ := strings.Cut(e, "=")
		if pos, ok := idx[k]; ok {
			out[pos] = e
		} else {
			idx[k] = len(out)
			out = append(out, e)
		}
	}
	return out
}

func (b *boxBuilder) applyEnv(entries []string, unset []string, src sourceKind) error {
	for _, raw := range entries {
		key, val, hasVal, err := spec.ParseEnvEntry(raw)
		if err != nil {
			return err
		}
		if _, exists := b.envMap[key]; !exists {
			b.envOrder = append(b.envOrder, key)
		}
		b.envMap[key] = EnvBinding{Key: key, Value: val, HasValue: hasVal}
		if src == sourceProject && !hasVal {
			b.projectBareEnv[key] = struct{}{}
		}
	}
	for _, key := range unset {
		if err := spec.ValidateEnvKey(key); err != nil {
			return err
		}
		delete(b.envMap, key)
		delete(b.projectBareEnv, key)
	}
	return nil
}

func parseRAMBytes(s string) (int64, error) {
	if strings.TrimSpace(s) == "" {
		return 0, spec.UsageError("memory value must not be empty", nil)
	}
	n, err := units.RAMInBytes(s)
	if err != nil || n <= 0 {
		return 0, spec.UsageError(fmt.Sprintf("invalid byte size %q", s), err)
	}
	return n, nil
}

// ValidateAgainstHostPolicy enforces host.policy resource caps (combined box + sidecars),
// GPU approval, and allowed_registries for both the main container and all sidecars.
func ValidateAgainstHostPolicy(box *ResolvedBox, hostName string, host HostConfig) error {
	policy := host.Policy

	totalCPUs := box.CPUs
	totalMem := box.MemoryBytes
	for _, svc := range box.Services {
		totalCPUs += svc.CPUs
		totalMem += svc.MemoryBytes
		if policy.MaxPIDs != nil && svc.PIDsLimit > *policy.MaxPIDs {
			return spec.PolicyError(
				fmt.Sprintf("service %q pids_limit %d exceeds host %q policy.max_pids %d", svc.Name, svc.PIDsLimit, hostName, *policy.MaxPIDs),
				nil,
			)
		}
	}

	if policy.MaxCPUs != nil && totalCPUs > *policy.MaxCPUs {
		return spec.PolicyError(
			fmt.Sprintf("combined cpus %.2f exceeds host %q policy.max_cpus %.2f", totalCPUs, hostName, *policy.MaxCPUs),
			nil,
		)
	}
	if policy.MaxMemory != nil {
		maxBytes, err := parseRAMBytes(*policy.MaxMemory)
		if err != nil {
			return err
		}
		if totalMem > maxBytes {
			return spec.PolicyError(
				fmt.Sprintf("combined memory %d bytes exceeds host %q policy.max_memory %s", totalMem, hostName, *policy.MaxMemory),
				nil,
			)
		}
	}
	if policy.MaxPIDs != nil && box.PIDsLimit > *policy.MaxPIDs {
		return spec.PolicyError(
			fmt.Sprintf("pids_limit %d exceeds host %q policy.max_pids %d", box.PIDsLimit, hostName, *policy.MaxPIDs),
			nil,
		)
	}
	if box.GPUs != "" && box.GPUs != "0" && !policy.AllowGPU {
		return spec.PolicyError(
			fmt.Sprintf("box %q requests gpus=%q but host %q has policy.allow_gpu=false", box.Identity.Box, box.GPUs, hostName),
			nil,
		)
	}
	if len(policy.AllowedRegistries) > 0 {
		if !registryAllowed(box.ImageDomain, policy.AllowedRegistries) {
			return spec.PolicyError(
				fmt.Sprintf("image %q (registry %q) is not in host %q policy.allowed_registries", box.Image, box.ImageDomain, hostName),
				nil,
			)
		}
		for _, svc := range box.Services {
			if !registryAllowed(svc.ImageDomain, policy.AllowedRegistries) {
				return spec.PolicyError(
					fmt.Sprintf("service %q image %q (registry %q) is not in host %q policy.allowed_registries", svc.Name, svc.Image, svc.ImageDomain, hostName),
					nil,
				)
			}
		}
	}
	return nil
}

func registryAllowed(domain string, allowed []string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	for _, a := range allowed {
		if strings.ToLower(strings.TrimSpace(a)) == d {
			return true
		}
	}
	return false
}

// Layer1Warnings returns non-fatal warnings when a resolved manifest sets Layer 2 daemon fields
// on a host without the Layer 2 daemon active.
func Layer1Warnings(box *ResolvedBox, global *GlobalManifest) []string {
	var warns []string
	if box.IdleTimeout > 0 {
		warns = append(warns, fmt.Sprintf("idle_timeout=%s requires the Layer 2 host daemon and is ignored in Layer 1", box.IdleTimeout))
	}
	if global != nil && global.Defaults.Host != nil && *global.Defaults.Host == "auto" {
		warns = append(warns, `defaults.host="auto" requires the Layer 2 host daemon; specify a host or configure placement`)
	}
	return warns
}
