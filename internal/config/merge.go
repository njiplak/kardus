package config

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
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
// CPUs, MemoryBytes, and PIDsLimit are always positive: unset values take the defaults.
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

// TrustRequirements lists bare env names and network.allow domains requested by ./kardus.yml,
// and the ./kardus.local.yml content when that file sets any field of the box.
type TrustRequirements struct {
	RepoPath     string
	EnvNames     []string
	NetworkAllow []string

	// The local manifest can set fields that ./kardus.yml cannot (env_file, host, looser
	// network rules), and a repository can ship one, so its content needs approval too.
	LocalPath   string
	LocalSHA256 string
	LocalFields []string // "field=value" lines set by the local manifest, env values masked
}

// Origin records which configuration layer last set one resolved field.
type Origin struct {
	Source string `json:"source"`        // builtin, global, project, local, env, or cli
	Via    string `json:"via,omitempty"` // "defaults", "template <name>", or "box"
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

	// Origins maps each resolved field ("cpus", "env.KEY", "services.db.image",
	// "network.allow.<entry>") to the layer that set it.
	Origins map[string]Origin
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

func (k sourceKind) String() string {
	switch k {
	case sourceGlobal:
		return "global"
	case sourceProject:
		return "project"
	case sourceLocal:
		return "local"
	case sourceEnv:
		return "env"
	case sourceCLI:
		return "cli"
	default:
		return "builtin"
	}
}

// layer identifies the manifest section that one apply step reads from.
type layer struct {
	src sourceKind
	via string
}

func defaultsLayer() layer                         { return layer{src: sourceGlobal, via: "defaults"} }
func templateLayer(src sourceKind, n string) layer { return layer{src: src, via: "template " + n} }
func boxLayer(src sourceKind) layer                { return layer{src: src, via: "box"} }

type sidecarDefaults struct {
	cpus      float64
	memory    string
	pidsLimit int64
	origins   map[string]Origin // origin of each default, keyed by "cpus", "memory", "pids_limit"
}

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
	gpus        GPURequest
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

	sidecar sidecarDefaults
	origins map[string]Origin
}

func newBuiltinBuilder() *boxBuilder {
	return &boxBuilder{
		runtime:     "podman",
		shell:       "/bin/bash",
		workdir:     "/workspace",
		cpus:        2,
		memory:      "4g",
		pidsLimit:   512,
		gpus:        "0",
		shmSize:     "64m",
		idleTimeout: "0",
		ports:       make(map[int]struct{}),
		services:    make(map[string]ServiceSpec),
		networkMode: spec.NetworkBridge,
		allowSet:    make(map[string]struct{}),
		blockMeta:   true,
		blockPriv:   true,
		syncMode:    "git",
		branchPref:  "ai/",
		syncExclude: []string{".git", "node_modules", ".venv", "dist"},
		envMap:      make(map[string]EnvBinding),
		origins:     make(map[string]Origin),
	}
}

// set checks the field rule for the layer's manifest kind and records the field origin.
// value is only inspected for trueOnly rules, which reject false.
func (b *boxBuilder) set(field string, l layer, value any) error {
	rule := boxRule(field)
	switch rule.scopeFor(l.src) {
	case forbidden:
		return spec.PolicyError(fmt.Sprintf("%s manifest cannot set %s", l.src, rule.Path), nil)
	case trueOnly:
		if v, ok := value.(bool); ok && !v {
			return spec.PolicyError(fmt.Sprintf("%s manifest cannot set %s: false", l.src, rule.Path), nil)
		}
	}
	b.origins[field] = Origin{Source: l.src.String(), Via: l.via}
	return nil
}

func setField[T any](b *boxBuilder, field string, l layer, src *T, dst *T) error {
	if src == nil {
		return nil
	}
	if err := b.set(field, l, *src); err != nil {
		return err
	}
	*dst = *src
	return nil
}

// setPtr is setField for builder fields that stay optional pointers (sidecar settings).
func setPtr[T any](b *boxBuilder, field string, l layer, src *T, dst **T) error {
	if src == nil {
		return nil
	}
	if err := b.set(field, l, *src); err != nil {
		return err
	}
	*dst = src
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := slices.Collect(maps.Keys(m))
	slices.Sort(keys)
	return keys
}

// setList applies a plain list field: an explicit list (including []) replaces the inherited list.
func setList(b *boxBuilder, field string, l layer, src *[]string, dst *[]string) error {
	if src == nil {
		return nil
	}
	if err := b.set(field, l, nil); err != nil {
		return err
	}
	*dst = slices.Clone(*src)
	if *dst == nil {
		*dst = []string{}
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *boxBuilder) applyDefaults(d DefaultsConfig) error {
	l := defaultsLayer()
	err := firstErr(
		setField(b, "host", l, d.Host, &b.host),
		b.setRuntime(d.Runtime),
		setField(b, "idle_timeout", l, d.IdleTimeout, &b.idleTimeout),
		setField(b, "cpus", l, d.CPUs, &b.cpus),
		setField(b, "memory", l, d.Memory, &b.memory),
		setField(b, "pids_limit", l, d.PIDsLimit, &b.pidsLimit),
		setField(b, "shm_size", l, d.ShmSize, &b.shmSize),
	)
	if err != nil {
		return err
	}
	if d.Network != nil {
		if err := b.applyNetwork(*d.Network, l); err != nil {
			return err
		}
	}
	if d.Sync != nil {
		if err := b.applySync(*d.Sync, l); err != nil {
			return err
		}
	}
	return nil
}

// setRuntime applies defaults.runtime, which has no box-level field or origin.
func (b *boxBuilder) setRuntime(runtime *string) error {
	if runtime == nil {
		return nil
	}
	if err := validateRuntime("defaults.runtime", *runtime); err != nil {
		return err
	}
	b.runtime = *runtime
	return nil
}

// snapshotSidecarDefaults records the limits that sidecars inherit when they set none.
// It runs after built-in and global defaults, before any template or box.
func (b *boxBuilder) snapshotSidecarDefaults() {
	b.sidecar = sidecarDefaults{cpus: b.cpus, memory: b.memory, pidsLimit: b.pidsLimit, origins: map[string]Origin{}}
	for _, field := range []string{"cpus", "memory", "pids_limit"} {
		o, ok := b.origins[field]
		if !ok {
			o = Origin{Source: sourceBuiltin.String()}
		}
		o.Via = "sidecar default"
		b.sidecar.origins[field] = o
	}
}

func (b *boxBuilder) applyTemplate(name string, t TemplateSpec, src sourceKind) error {
	return b.applyWorkload(t.WorkloadSpec, templateLayer(src, name))
}

func (b *boxBuilder) applyBox(box BoxSpec, src sourceKind) error {
	l := boxLayer(src)
	err := firstErr(
		setField(b, "template", l, box.Template, &b.template),
		setField(b, "host", l, box.Host, &b.host),
		setList(b, "need", l, box.Need, &b.need),
		setField(b, "env_file", l, box.EnvFile, &b.envFile),
	)
	if err != nil {
		return err
	}
	return b.applyWorkload(box.WorkloadSpec, l)
}

func (b *boxBuilder) applyWorkload(w WorkloadSpec, l layer) error {
	err := firstErr(
		setField(b, "image", l, w.Image, &b.image),
		setField(b, "shell", l, w.Shell, &b.shell),
		setField(b, "workdir", l, w.Workdir, &b.workdir),
		setField(b, "cpus", l, w.CPUs, &b.cpus),
		setField(b, "memory", l, w.Memory, &b.memory),
		setField(b, "pids_limit", l, w.PIDsLimit, &b.pidsLimit),
		setField(b, "gpus", l, w.GPUs, &b.gpus),
		setField(b, "shm_size", l, w.ShmSize, &b.shmSize),
		setField(b, "idle_timeout", l, w.IdleTimeout, &b.idleTimeout),
		b.applyPorts(w.Ports, w.PortsUnset, l),
		b.applyServices(w.Services, l),
	)
	if err != nil {
		return err
	}
	if w.Network != nil {
		if err := b.applyNetwork(*w.Network, l); err != nil {
			return err
		}
	}
	if w.Sync != nil {
		if err := b.applySync(*w.Sync, l); err != nil {
			return err
		}
	}
	return firstErr(
		b.applyEnv(w.Env, w.EnvUnset, l),
		setList(b, "on_create", l, w.OnCreate, &b.onCreate),
	)
}

func (b *boxBuilder) applyNetwork(n NetworkSpec, l layer) error {
	if n.Mode != nil {
		newMode := *n.Mode
		newRank, ok := spec.NetworkModeRank(newMode)
		if !ok {
			return spec.UsageError(fmt.Sprintf("invalid network.mode %q: must be bridge, restricted, or none", newMode), nil)
		}
		if l.src == sourceProject && boxRule("network.mode").Merge == mergeTighten {
			curRank, _ := spec.NetworkModeRank(b.networkMode)
			if newRank < curRank {
				return spec.PolicyError(
					fmt.Sprintf("project manifest cannot loosen network.mode from %q to %q", b.networkMode, newMode),
					nil,
				)
			}
		}
		if err := b.set("network.mode", l, newMode); err != nil {
			return err
		}
		b.networkMode = newMode
	}
	for _, entry := range n.Allow {
		canon, err := spec.CanonicalNetworkAllowEntry(entry)
		if err != nil {
			return err
		}
		field := "network.allow." + canon
		// Union merge: an entry that a trusted layer already lists keeps that origin,
		// so only entries that come from the project alone need trust approval.
		if prev, seen := b.origins[field]; seen && prev.Source != sourceProject.String() {
			continue
		}
		if err := b.set(field, l, canon); err != nil {
			return err
		}
		b.allowSet[canon] = struct{}{}
	}
	return firstErr(
		setField(b, "network.block_metadata", l, n.BlockMetadata, &b.blockMeta),
		setField(b, "network.block_private", l, n.BlockPrivate, &b.blockPriv),
	)
}

func (b *boxBuilder) applySync(s SyncSpec, l layer) error {
	return firstErr(
		setField(b, "sync.mode", l, s.Mode, &b.syncMode),
		setField(b, "sync.branch_prefix", l, s.BranchPrefix, &b.branchPref),
		setList(b, "sync.exclude", l, s.Exclude, &b.syncExclude),
	)
}

func (b *boxBuilder) applyPorts(ports []int, unset []int, l layer) error {
	for _, p := range ports {
		if err := spec.ValidatePort(p); err != nil {
			return err
		}
		if err := b.set("ports."+strconv.Itoa(p), l, p); err != nil {
			return err
		}
		b.ports[p] = struct{}{}
	}
	for _, p := range unset {
		if err := b.set("ports_unset", l, p); err != nil {
			return err
		}
		delete(b.ports, p)
		delete(b.origins, "ports."+strconv.Itoa(p))
	}
	return nil
}

func (b *boxBuilder) applyServices(svcs map[string]ServiceSpec, l layer) error {
	for _, name := range sortedKeys(svcs) {
		incoming := svcs[name]
		prefix := "services." + name + "."
		cur := b.services[name]
		err := firstErr(
			setPtr(b, prefix+"image", l, incoming.Image, &cur.Image),
			setPtr(b, prefix+"cpus", l, incoming.CPUs, &cur.CPUs),
			setPtr(b, prefix+"memory", l, incoming.Memory, &cur.Memory),
			setPtr(b, prefix+"pids_limit", l, incoming.PIDsLimit, &cur.PIDsLimit),
		)
		if err != nil {
			return err
		}
		if len(incoming.Env) > 0 {
			if err := b.set(prefix+"env", l, nil); err != nil {
				return err
			}
			cur.Env = mergeLiteralEnvSlice(cur.Env, incoming.Env)
		}
		b.services[name] = cur
	}
	return nil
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

func (b *boxBuilder) applyEnv(entries []string, unset []string, l layer) error {
	for _, raw := range entries {
		key, val, hasVal, err := spec.ParseEnvEntry(raw)
		if err != nil {
			return err
		}
		if err := b.set("env."+key, l, nil); err != nil {
			return err
		}
		if _, exists := b.envMap[key]; !exists {
			b.envOrder = append(b.envOrder, key)
		}
		b.envMap[key] = EnvBinding{Key: key, Value: val, HasValue: hasVal}
	}
	for _, key := range unset {
		if err := spec.ValidateEnvKey(key); err != nil {
			return err
		}
		if err := b.set("env_unset", l, nil); err != nil {
			return err
		}
		delete(b.envMap, key)
		delete(b.origins, "env."+key)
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

// validCPUs reports whether a CPU request is a finite positive number.
func validCPUs(v float64) bool {
	return v > 0 && !math.IsInf(v, 0) && !math.IsNaN(v)
}

func validateRuntime(label, runtime string) error {
	switch runtime {
	case "podman":
		return nil
	case "incus", "docker":
		return spec.UsageError(
			fmt.Sprintf("%s %q has no runtime driver yet (only podman is supported; Layer 3 tracks alternative runtimes)", label, runtime),
			nil,
		).WithReason("", fmt.Sprintf("set %s: podman", label))
	default:
		return spec.UsageError(fmt.Sprintf("%s %q is unsupported (expected podman)", label, runtime), nil)
	}
}

// ValidateAgainstHostPolicy enforces host.policy resource caps (combined box + sidecars),
// GPU approval, and allowed_registries for both the main container and all sidecars.
// Every limit on a ResolvedBox is positive, so sidecars cannot lower or skip the totals.
func ValidateAgainstHostPolicy(box *ResolvedBox, hostName string, host HostConfig) error {
	policy := host.Policy

	totalCPUs := box.CPUs
	totalMem := box.MemoryBytes
	limitsValid := validCPUs(box.CPUs) && box.MemoryBytes > 0 && box.PIDsLimit > 0
	for _, svc := range box.Services {
		totalCPUs += svc.CPUs
		totalMem += svc.MemoryBytes
		limitsValid = limitsValid && validCPUs(svc.CPUs) && svc.MemoryBytes > 0 && svc.PIDsLimit > 0
		if policy.MaxPIDs != nil && svc.PIDsLimit > *policy.MaxPIDs {
			return spec.PolicyError(
				fmt.Sprintf("service %q pids_limit %d exceeds host %q policy.max_pids %d", svc.Name, svc.PIDsLimit, hostName, *policy.MaxPIDs),
				nil,
			)
		}
	}
	if !limitsValid {
		return spec.PolicyError(fmt.Sprintf("box %q has a missing or non-positive resource limit", box.Identity.Box), nil)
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
		// The CLI cannot tell from the manifest whether the host runs the daemon, so state
		// the condition instead of claiming the setting is ignored.
		warns = append(warns, fmt.Sprintf("idle_timeout=%s takes effect only when the Layer 2 host daemon runs (kardus host daemon install <host>)", box.IdleTimeout))
	}
	if box.Host == "auto" {
		warns = append(warns, `defaults.host="auto" requires the Layer 2 host daemon (kardus host daemon install <host>)`)
	}
	return warns
}
