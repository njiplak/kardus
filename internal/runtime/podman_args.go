package runtime

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/docker/go-units"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// Built-in limits applied to any sidecar that leaves a limit unset, so every sidecar
// receives every control in docs/02-security-and-os-portability.md section 4.
const (
	DefaultSidecarCPUs   = 2.0
	DefaultSidecarMemory = "4g"
	DefaultSidecarPIDs   = 512
)

// EnvFilePath is the tmpfs secrets file inside every box (docs/02 section 6).
const EnvFilePath = "/run/kardus/env"

// keepAliveSeconds is the argument of the box keep-alive process (about 68 years).
const keepAliveSeconds = "2147483647"

// hardeningArgs are the mandatory controls for every box and sidecar container
// (docs/02-security-and-os-portability.md section 4).
func hardeningArgs() []string {
	return []string{
		"--userns=auto",
		"--cap-drop=all",
		"--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID",
		"--security-opt=no-new-privileges:true",
		"--restart=no",
	}
}

// limits are the resolved cgroup limits for one container.
type limits struct {
	CPUs        float64
	MemoryBytes int64
	PIDs        int64
}

// limitArgs renders limits, omitting a flag only when skip names its controller
// (the user passed --allow-unlimited on a host without that cgroup controller).
func limitArgs(l limits, skip map[string]bool) []string {
	var args []string
	if !skip["cpu"] {
		args = append(args, "--cpus="+strconv.FormatFloat(l.CPUs, 'f', -1, 64))
	}
	if !skip["memory"] {
		args = append(args, "--memory="+strconv.FormatInt(l.MemoryBytes, 10))
	}
	if !skip["pids"] {
		args = append(args, "--pids-limit="+strconv.FormatInt(l.PIDs, 10))
	}
	return args
}

func labelArgs(labels map[string]string) []string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	args := make([]string, 0, len(keys))
	for _, k := range keys {
		args = append(args, "--label="+k+"="+labels[k])
	}
	return args
}

// gpuArgs passes GPUs with CDI device names (docs/03-config-kardus-yml.md section 6).
func gpuArgs(gpus string) ([]string, error) {
	switch gpus {
	case "", "0":
		return nil, nil
	case "all":
		return []string{"--device=nvidia.com/gpu=all"}, nil
	}
	n, err := strconv.Atoi(gpus)
	if err != nil || n < 0 {
		return nil, spec.UsageError(fmt.Sprintf("invalid gpus value %q", gpus), nil)
	}
	args := make([]string, 0, n)
	for i := range n {
		args = append(args, "--device=nvidia.com/gpu="+strconv.Itoa(i))
	}
	return args, nil
}

// mainCreate holds everything needed to build the main box "podman create" call.
type mainCreate struct {
	Name         string
	Hostname     string
	Image        string // digest-pinned reference
	Network      string
	Volume       string
	Workdir      string
	ShmBytes     int64
	GPUs         string
	Ports        []int
	Limits       limits
	Labels       map[string]string
	Skip         map[string]bool
	AgentBinary  string
	Restricted   bool
	ServiceNames []string
}

// mainCreateArgs builds the main box container. The keep-alive process runs under
// catatonit (--init) so the box survives without a TTY and reaps zombies.
func mainCreateArgs(m mainCreate) ([]string, error) {
	args := []string{"create", "--name=" + m.Name, "--hostname=" + m.Hostname}
	args = append(args, hardeningArgs()...)
	args = append(args, "--user=0:0", "--network="+m.Network)
	args = append(args, limitArgs(m.Limits, m.Skip)...)
	args = append(args, "--shm-size="+strconv.FormatInt(m.ShmBytes, 10))
	gpu, err := gpuArgs(m.GPUs)
	if err != nil {
		return nil, err
	}
	args = append(args, gpu...)
	for _, p := range m.Ports {
		args = append(args, fmt.Sprintf("--publish=127.0.0.1::%d/tcp", p))
	}
	args = append(args,
		"--tmpfs=/run/kardus:rw,noexec,nosuid,nodev,mode=0700,size=1m",
		"--volume="+m.Volume+":/workspace:U",
		"--workdir="+m.Workdir,
	)
	if m.AgentBinary != "" {
		args = append(args, "--mount=type=bind,source="+m.AgentBinary+",destination="+AgentMountPath+",ro,relabel=shared")
	}
	if m.Restricted {
		noProxy := append([]string{"localhost", "127.0.0.1", ProxyAlias}, m.ServiceNames...)
		noProxyVal := strings.Join(noProxy, ",")
		args = append(args,
			"--env=HTTP_PROXY="+ProxyURL,
			"--env=HTTPS_PROXY="+ProxyURL,
			"--env=http_proxy="+ProxyURL,
			"--env=https_proxy="+ProxyURL,
			"--env=NO_PROXY="+noProxyVal,
			"--env=no_proxy="+noProxyVal,
		)
	}
	args = append(args, labelArgs(m.Labels)...)
	args = append(args, "--init", "--entrypoint=sleep", m.Image, keepAliveSeconds)
	return args, nil
}

// proxyCreate holds everything needed to build the managed restricted-mode egress proxy sidecar.
type proxyCreate struct {
	Name        string
	Image       string // box's already-approved digest-pinned image
	Network     string
	AgentBinary string
	SpecArg     string
	Labels      map[string]string
	Skip        map[string]bool
}

// proxyCreateArgs builds a hardened read-only sidecar running the static Kardus binary
// in "agent proxy" mode on the box's dedicated network.
func proxyCreateArgs(p proxyCreate) []string {
	proxyLimits := limits{CPUs: 0.5, MemoryBytes: 128 << 20, PIDs: 128}
	args := []string{
		"create",
		"--name=" + p.Name,
		"--userns=auto",
		"--cap-drop=all",
		"--security-opt=no-new-privileges:true",
		"--restart=no",
		"--read-only",
		"--network=" + p.Network,
		"--network-alias=" + ProxyAlias,
	}
	args = append(args, limitArgs(proxyLimits, p.Skip)...)
	args = append(args, "--mount=type=bind,source="+p.AgentBinary+",destination="+AgentMountPath+",ro,relabel=shared")
	args = append(args, labelArgs(p.Labels)...)
	args = append(args, "--entrypoint="+AgentMountPath, p.Image, "agent", "proxy", "--listen", ProxyListenAddr, "--spec", p.SpecArg)
	return args
}

// sidecarCreate holds everything needed to build one sidecar "podman create" call.
type sidecarCreate struct {
	Name    string
	Service string
	Image   string // digest-pinned reference
	Network string
	Env     []string // literal KEY=VALUE entries only (docs/02 section 4.1)
	Limits  limits
	Labels  map[string]string
	Skip    map[string]bool
}

// sidecarCreateArgs builds one sidecar container on the box network. The service name
// is a network alias, so the box reaches it by name (for example db:5432).
func sidecarCreateArgs(s sidecarCreate) []string {
	args := []string{"create", "--name=" + s.Name}
	args = append(args, hardeningArgs()...)
	args = append(args, "--network="+s.Network, "--network-alias="+s.Service)
	args = append(args, limitArgs(s.Limits, s.Skip)...)
	for _, e := range s.Env {
		args = append(args, "--env="+e)
	}
	args = append(args, labelArgs(s.Labels)...)
	return append(args, s.Image)
}

// boxLimits resolves and validates the main container limits.
func boxLimits(p protocol.BoxCreateParams) (limits, error) {
	if !(p.CPUs > 0) || math.IsInf(p.CPUs, 0) {
		return limits{}, spec.UsageError(fmt.Sprintf("cpus must be a positive number, got %v", p.CPUs), nil)
	}
	mem, err := parseBytes("memory", p.Memory)
	if err != nil {
		return limits{}, err
	}
	if p.PIDsLimit <= 0 {
		return limits{}, spec.UsageError(fmt.Sprintf("pids_limit must be positive, got %d", p.PIDsLimit), nil)
	}
	return limits{CPUs: p.CPUs, MemoryBytes: mem, PIDs: p.PIDsLimit}, nil
}

// sidecarLimits applies the built-in defaults to unset sidecar limits and rejects
// negative or non-finite values.
func sidecarLimits(name string, s protocol.ServiceParams) (limits, error) {
	l := limits{CPUs: s.CPUs, PIDs: s.PIDsLimit}
	if l.CPUs == 0 {
		l.CPUs = DefaultSidecarCPUs
	}
	if !(l.CPUs > 0) || math.IsInf(l.CPUs, 0) {
		return limits{}, spec.UsageError(fmt.Sprintf("service %q cpus must be a positive number", name), nil)
	}
	memStr := s.Memory
	if memStr == "" {
		memStr = DefaultSidecarMemory
	}
	mem, err := parseBytes(fmt.Sprintf("service %q memory", name), memStr)
	if err != nil {
		return limits{}, err
	}
	l.MemoryBytes = mem
	if l.PIDs == 0 {
		l.PIDs = DefaultSidecarPIDs
	}
	if l.PIDs < 0 {
		return limits{}, spec.UsageError(fmt.Sprintf("service %q pids_limit must be positive", name), nil)
	}
	return l, nil
}

func parseBytes(field, s string) (int64, error) {
	n, err := units.RAMInBytes(s)
	if err != nil || n <= 0 {
		return 0, spec.UsageError(fmt.Sprintf("invalid %s %q", field, s), err)
	}
	return n, nil
}
