package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/distribution/reference"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

// Runner runs one podman command with an argument array (never through a shell).
type Runner interface {
	Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error)
}

// CommandError reports a failed podman command.
type CommandError struct {
	Args     []string
	ExitCode int
	Stderr   string
}

func (e *CommandError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = "no error output"
	}
	sub := ""
	if len(e.Args) > 0 {
		sub = e.Args[0]
	}
	return fmt.Sprintf("podman %s exited %d: %s", sub, e.ExitCode, msg)
}

// ExecRunner runs the real podman binary.
type ExecRunner struct {
	Binary string
}

// Run executes podman with args and returns its stdout.
func (r ExecRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	bin := r.Binary
	if bin == "" {
		bin = "podman"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return out.Bytes(), spec.PrerequisiteError("run podman", err)
		}
		return out.Bytes(), &CommandError{Args: args, ExitCode: ee.ExitCode(), Stderr: errb.String()}
	}
	return out.Bytes(), nil
}

// Podman is the Layer 1 rootless Podman RuntimeDriver (docs/01-architecture.md section 6.1).
type Podman struct {
	Runner Runner
	// Binary is the podman executable used for interactive exec (default "podman").
	Binary string
	// SelfPath is this host agent binary, re-executed under "podman unshare" to
	// install namespace firewall rules.
	SelfPath string
	// ExecCommand builds interactive exec processes (tests replace it).
	ExecCommand func(ctx context.Context, name string, args ...string) *exec.Cmd
	Now         func() time.Time
}

// NewPodman returns a driver using the real podman binary and this executable.
func NewPodman() (*Podman, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, spec.PrerequisiteError("resolve host agent path", err)
	}
	return &Podman{Runner: ExecRunner{}, SelfPath: self}, nil
}

// Name returns the runtime name reported in box.create.
func (p *Podman) Name() string { return "podman" }

func (p *Podman) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Podman) run(ctx context.Context, args ...string) ([]byte, error) {
	return p.Runner.Run(ctx, nil, args...)
}

// exists runs "podman <kind> exists <name>" (exit 0 = present, 1 = absent).
func (p *Podman) exists(ctx context.Context, kind, name string) (bool, error) {
	_, err := p.run(ctx, kind, "exists", name)
	if err == nil {
		return true, nil
	}
	var ce *CommandError
	if errors.As(err, &ce) && ce.ExitCode == 1 {
		return false, nil
	}
	return false, err
}

// podmanInfo is the subset of "podman info --format json" Kardus reads.
type podmanInfo struct {
	Host struct {
		CgroupVersion     string   `json:"cgroupVersion"`
		CgroupControllers []string `json:"cgroupControllers"`
		Security          struct {
			Rootless       bool `json:"rootless"`
			SELinuxEnabled bool `json:"selinuxEnabled"`
		} `json:"security"`
	} `json:"host"`
	Version struct {
		Version string `json:"Version"`
	} `json:"version"`
}

func (p *Podman) info(ctx context.Context) (podmanInfo, error) {
	var info podmanInfo
	out, err := p.run(ctx, "info", "--format", "json")
	if err != nil {
		return info, spec.PrerequisiteError("podman info failed", err)
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return info, spec.PrerequisiteError("parse podman info", err)
	}
	return info, nil
}

// Create builds the box network, volume, optional restricted proxy sidecar, user sidecars,
// and main container with every hardening control, after resolving all image tags to digests.
func (p *Podman) Create(ctx context.Context, req protocol.BoxCreateParams) (protocol.BoxCreateResult, error) {
	if err := ValidateCreate(req); err != nil {
		return protocol.BoxCreateResult{}, err
	}
	if req.Network.Mode == spec.NetworkRestricted && p.SelfPath == "" {
		return protocol.BoxCreateResult{}, spec.PrerequisiteError("network.mode \"restricted\" needs the host agent executable path to launch the egress proxy sidecar", nil)
	}
	hash := spec.DeriveHash(req.Scope, req.Owner, req.ProjectID, req.Box)
	name := spec.ContainerName(hash)
	if ok, err := p.exists(ctx, "container", name); err != nil {
		return protocol.BoxCreateResult{}, err
	} else if ok {
		return protocol.BoxCreateResult{}, spec.UsageError(fmt.Sprintf("box container %s already exists (remove it or run kardus up --recreate)", name), nil)
	}

	info, err := p.info(ctx)
	if err != nil {
		return protocol.BoxCreateResult{}, err
	}
	skip, warnings, err := missingControllers(info.Host.CgroupControllers, req.AllowUnlimited)
	if err != nil {
		return protocol.BoxCreateResult{}, err
	}

	boxLim, err := boxLimits(req)
	if err != nil {
		return protocol.BoxCreateResult{}, err
	}
	shm, err := parseBytes("shm_size", req.ShmSize)
	if err != nil {
		return protocol.BoxCreateResult{}, err
	}

	pinned, digest, err := p.resolveImage(ctx, req.Image)
	if err != nil {
		return protocol.BoxCreateResult{}, err
	}
	svcNames := make([]string, 0, len(req.Services))
	for n := range req.Services {
		svcNames = append(svcNames, n)
	}
	slices.Sort(svcNames)
	svcPinned := make(map[string]string, len(svcNames))
	svcDigests := make(map[string]string, len(svcNames))
	for _, n := range svcNames {
		sp, sd, err := p.resolveImage(ctx, req.Services[n].Image)
		if err != nil {
			return protocol.BoxCreateResult{}, err
		}
		svcPinned[n], svcDigests[n] = sp, sd
	}

	labels := identityLabels(req, p.now())
	netName, volName := spec.NetworkName(hash), spec.VolumeName(hash)

	var created []string
	createdNet := false
	cleanup := func() {
		for _, c := range created {
			_, _ = p.run(context.WithoutCancel(ctx), "rm", "--force", "--ignore", "--volumes", c)
		}
		if createdNet {
			_, _ = p.run(context.WithoutCancel(ctx), "network", "rm", "--force", netName)
		}
	}

	if ok, err := p.exists(ctx, "network", netName); err != nil {
		return protocol.BoxCreateResult{}, err
	} else if !ok {
		args := append([]string{"network", "create"}, labelArgs(labels)...)
		if req.Network.Mode == spec.NetworkNone {
			args = append(args, "--internal")
		}
		if _, err := p.run(ctx, append(args, netName)...); err != nil {
			return protocol.BoxCreateResult{}, spec.PrerequisiteError("create box network", err)
		}
		createdNet = true
	}
	if ok, err := p.exists(ctx, "volume", volName); err != nil {
		cleanup()
		return protocol.BoxCreateResult{}, err
	} else if !ok {
		args := append([]string{"volume", "create"}, labelArgs(labels)...)
		if _, err := p.run(ctx, append(args, volName)...); err != nil {
			cleanup()
			return protocol.BoxCreateResult{}, spec.PrerequisiteError("create box volume", err)
		}
	}

	if req.Network.Mode == spec.NetworkRestricted {
		proxySpecArg, err := ProxySpec{
			Allow:         req.Network.Allow,
			BlockMetadata: req.Network.BlockMetadata,
			BlockPrivate:  req.Network.BlockPrivate,
		}.Encode()
		if err != nil {
			cleanup()
			return protocol.BoxCreateResult{}, err
		}
		pl := cloneLabels(labels)
		pl[spec.LabelImageDigest] = digest
		pl[LabelRole] = RoleProxy
		pname := spec.ProxyName(hash)
		pArgs := proxyCreateArgs(proxyCreate{
			Name:        pname,
			Image:       pinned,
			Network:     netName,
			AgentBinary: p.SelfPath,
			SpecArg:     proxySpecArg,
			Labels:      pl,
			Skip:        skip,
		})
		if _, err := p.run(ctx, pArgs...); err != nil {
			cleanup()
			return protocol.BoxCreateResult{}, spec.PrerequisiteError("create restricted egress proxy sidecar", err)
		}
		created = append(created, pname)
	}

	for _, n := range svcNames {
		svc := req.Services[n]
		lim, err := sidecarLimits(n, svc)
		if err != nil {
			cleanup()
			return protocol.BoxCreateResult{}, err
		}
		sl := cloneLabels(labels)
		sl[spec.LabelImageDigest] = svcDigests[n]
		sl[LabelService] = n
		sname := spec.SidecarName(hash, n)
		args := sidecarCreateArgs(sidecarCreate{
			Name: sname, Service: n, Image: svcPinned[n], Network: netName,
			Env: svc.Env, Limits: lim, Labels: sl, Skip: skip,
		})
		if _, err := p.run(ctx, args...); err != nil {
			cleanup()
			return protocol.BoxCreateResult{}, spec.PrerequisiteError(fmt.Sprintf("create sidecar %q", n), err)
		}
		created = append(created, sname)
	}

	labels[spec.LabelImageDigest] = digest
	workdir := req.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	args, err := mainCreateArgs(mainCreate{
		Name: name, Hostname: req.Box, Image: pinned, Network: netName, Volume: volName,
		Workdir: workdir, ShmBytes: shm, GPUs: req.GPUs, Ports: req.Ports,
		Limits: boxLim, Labels: labels, Skip: skip,
		AgentBinary:  p.SelfPath,
		Restricted:   req.Network.Mode == spec.NetworkRestricted,
		ServiceNames: svcNames,
	})
	if err != nil {
		cleanup()
		return protocol.BoxCreateResult{}, err
	}
	if _, err := p.run(ctx, args...); err != nil {
		cleanup()
		return protocol.BoxCreateResult{}, spec.PrerequisiteError("create box container", err)
	}

	return protocol.BoxCreateResult{
		ID:             name,
		Runtime:        p.Name(),
		Rootless:       info.Host.Security.Rootless,
		ImageDigest:    digest,
		ServiceDigests: svcDigests,
		Status:         "created",
		Volume:         volName,
		Network:        netName,
		Warnings:       warnings,
	}, nil
}

// missingControllers checks that cpu, memory, and pids cgroup controllers are delegated.
// Without --allow-unlimited a missing controller fails with exit code 5
// (docs/02-security-and-os-portability.md section 8.4).
func missingControllers(available []string, allowUnlimited bool) (map[string]bool, []string, error) {
	skip := map[string]bool{}
	var missing []string
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(available, c) {
			missing = append(missing, c)
			skip[c] = true
		}
	}
	if len(missing) == 0 {
		return nil, nil, nil
	}
	if !allowUnlimited {
		return nil, nil, spec.PrerequisiteError(fmt.Sprintf(
			"cgroup controllers %s are not delegated to this user, so mandatory limits cannot apply; "+
				"delegate them with /etc/systemd/system/user@.service.d/delegate.conf (Delegate=cpu cpuset io memory pids) "+
				"or pass --allow-unlimited", strings.Join(missing, ", ")), nil)
	}
	return skip, []string{fmt.Sprintf("running without %s limits (--allow-unlimited)", strings.Join(missing, ", "))}, nil
}

// resolveImage pulls ref and returns a digest-pinned reference plus the digest.
func (p *Podman) resolveImage(ctx context.Context, ref string) (string, string, error) {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return "", "", spec.UsageError(fmt.Sprintf("invalid container image %q", ref), err)
	}
	if c, ok := named.(reference.Canonical); ok {
		return named.String(), c.Digest().String(), nil
	}
	full := reference.TagNameOnly(named).String()
	// Local snapshot/clone images live only in local Podman storage and are never pulled.
	if strings.HasPrefix(full, "localhost/kardus-") {
		if ok, err := p.exists(ctx, "image", full); err != nil {
			return "", "", err
		} else if !ok {
			return "", "", spec.PrerequisiteError(fmt.Sprintf("local snapshot image %s does not exist", full), nil)
		}
		out, err := p.run(ctx, "image", "inspect", "--format", "{{.Id}}", full)
		if err != nil {
			return "", "", spec.PrerequisiteError(fmt.Sprintf("inspect local snapshot image %s", full), err)
		}
		id := strings.TrimSpace(string(out))
		if id != "" && !strings.HasPrefix(id, "sha256:") {
			id = "sha256:" + id
		}
		return full, id, nil
	}
	if _, err := p.run(ctx, "pull", "--quiet", full); err != nil {
		return "", "", spec.PrerequisiteError(fmt.Sprintf("pull image %s", full), err)
	}
	out, err := p.run(ctx, "image", "inspect", "--format", "{{.Digest}}", full)
	if err != nil {
		return "", "", spec.PrerequisiteError(fmt.Sprintf("inspect image %s", full), err)
	}
	digest := strings.TrimSpace(string(out))
	if !strings.HasPrefix(digest, "sha256:") {
		return "", "", spec.PrerequisiteError(fmt.Sprintf("image %s has no registry digest", full), nil)
	}
	return reference.TrimNamed(named).String() + "@" + digest, digest, nil
}

func identityLabels(req protocol.BoxCreateParams, now time.Time) map[string]string {
	return map[string]string{
		spec.LabelManaged:   "true",
		spec.LabelSchema:    strconv.Itoa(version.LabelSchema),
		spec.LabelOwner:     req.Owner,
		spec.LabelScope:     req.Scope,
		spec.LabelProject:   req.Project,
		spec.LabelProjectID: req.ProjectID,
		spec.LabelBox:       req.Box,
		spec.LabelTemplate:  req.Template,
		spec.LabelSpecHash:  req.SpecHash,
		spec.LabelCreatedAt: now.UTC().Format(time.RFC3339),
	}
}

func cloneLabels(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+2)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// containerInspect is the subset of "podman container inspect" Kardus reads.
type containerInspect struct {
	Name  string `json:"Name"`
	State struct {
		Status string `json:"Status"`
	} `json:"State"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	NetworkSettings struct {
		SandboxKey string `json:"SandboxKey"`
		Ports      map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

func (p *Podman) inspectContainer(ctx context.Context, name string) (containerInspect, bool, error) {
	if ok, err := p.exists(ctx, "container", name); err != nil || !ok {
		return containerInspect{}, false, err
	}
	out, err := p.run(ctx, "container", "inspect", name)
	if err != nil {
		return containerInspect{}, false, err
	}
	var list []containerInspect
	if err := json.Unmarshal(out, &list); err != nil || len(list) == 0 {
		return containerInspect{}, false, fmt.Errorf("parse podman container inspect %s: %w", name, err)
	}
	return list[0], true, nil
}

func portsFromInspect(ci containerInspect) map[string]string {
	ports := map[string]string{}
	for key, binds := range ci.NetworkSettings.Ports {
		if len(binds) == 0 || binds[0].HostPort == "" {
			continue
		}
		port, _, _ := strings.Cut(key, "/")
		host := binds[0].HostIP
		if host == "" {
			host = "127.0.0.1"
		}
		ports[port] = host + ":" + binds[0].HostPort
	}
	if len(ports) == 0 {
		return nil
	}
	return ports
}

func recordFromLabels(name, status string, labels map[string]string) protocol.BoxRecord {
	schema, _ := strconv.Atoi(labels[spec.LabelSchema])
	return protocol.BoxRecord{
		ID:          name,
		Scope:       labels[spec.LabelScope],
		Owner:       labels[spec.LabelOwner],
		Project:     labels[spec.LabelProject],
		ProjectID:   labels[spec.LabelProjectID],
		Box:         labels[spec.LabelBox],
		Template:    labels[spec.LabelTemplate],
		Status:      status,
		ImageDigest: labels[spec.LabelImageDigest],
		SpecHash:    labels[spec.LabelSpecHash],
		CreatedAt:   labels[spec.LabelCreatedAt],
		Schema:      schema,
		Volume:      volumeFor(name),
		Network:     networkFor(name),
	}
}

func hashOf(id string) string     { return strings.TrimPrefix(id, "kardus-") }
func volumeFor(id string) string  { return spec.VolumeName(hashOf(id)) }
func networkFor(id string) string { return spec.NetworkName(hashOf(id)) }

// psEntry is the subset of "podman ps --format json" Kardus reads.
type psEntry struct {
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		HostIP        string `json:"host_ip"`
		ContainerPort int    `json:"container_port"`
		HostPort      int    `json:"host_port"`
	} `json:"Ports"`
}

func (p *Podman) ps(ctx context.Context, filters ...string) ([]psEntry, error) {
	args := []string{"ps", "--all", "--format", "json", "--filter", "label=" + spec.LabelManaged + "=true"}
	for _, f := range filters {
		args = append(args, "--filter", f)
	}
	out, err := p.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	var entries []psEntry
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, fmt.Errorf("parse podman ps: %w", err)
	}
	return entries, nil
}

// sidecars returns the sidecar container names of box id, sorted.
func (p *Podman) sidecars(ctx context.Context, id string) ([]string, error) {
	entries, err := p.ps(ctx, "name="+id+"-svc-")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if len(e.Names) > 0 && strings.HasPrefix(e.Names[0], id+"-svc-") && e.Labels[LabelService] != "" {
			names = append(names, e.Names[0])
		}
	}
	slices.Sort(names)
	return names, nil
}

// Inspect returns the box record of the main container.
func (p *Podman) Inspect(ctx context.Context, id string) (protocol.BoxRecord, bool, error) {
	ci, ok, err := p.inspectContainer(ctx, id)
	if err != nil || !ok {
		return protocol.BoxRecord{}, ok, err
	}
	rec := recordFromLabels(id, ci.State.Status, ci.Config.Labels)
	rec.Ports = portsFromInspect(ci)
	svcs, err := p.sidecars(ctx, id)
	if err != nil {
		return protocol.BoxRecord{}, false, err
	}
	for _, s := range svcs {
		rec.Services = append(rec.Services, strings.TrimPrefix(s, id+"-svc-"))
	}
	return rec, true, nil
}

// List returns main box containers owned by owner (and project_id when set).
// Passing empty owner lists all Kardus-managed boxes across the host (used by host.stats).
func (p *Podman) List(ctx context.Context, owner, projectID string) ([]protocol.BoxRecord, error) {
	var filters []string
	if owner != "" {
		filters = append(filters, "label="+spec.LabelOwner+"="+owner)
	}
	if projectID != "" {
		filters = append(filters, "label="+spec.LabelProjectID+"="+projectID)
	}
	entries, err := p.ps(ctx, filters...)
	if err != nil {
		return nil, err
	}
	byID := map[string]*protocol.BoxRecord{}
	var order []string
	var sidecars []psEntry
	for _, e := range entries {
		if len(e.Names) == 0 {
			continue
		}
		if e.Labels[LabelRole] == RoleProxy {
			continue
		}
		if e.Labels[LabelService] != "" {
			sidecars = append(sidecars, e)
			continue
		}
		rec := recordFromLabels(e.Names[0], e.State, e.Labels)
		for _, pt := range e.Ports {
			if rec.Ports == nil {
				rec.Ports = map[string]string{}
			}
			host := pt.HostIP
			if host == "" {
				host = "127.0.0.1"
			}
			rec.Ports[strconv.Itoa(pt.ContainerPort)] = host + ":" + strconv.Itoa(pt.HostPort)
		}
		byID[rec.ID] = &rec
		order = append(order, rec.ID)
	}
	for _, s := range sidecars {
		id, _, ok := strings.Cut(s.Names[0], "-svc-")
		if rec, found := byID[id]; ok && found {
			rec.Services = append(rec.Services, s.Labels[LabelService])
		}
	}
	slices.Sort(order)
	out := make([]protocol.BoxRecord, 0, len(order))
	for _, id := range order {
		slices.Sort(byID[id].Services)
		out = append(out, *byID[id])
	}
	return out, nil
}

// Start runs podman init, installs the namespace firewall, then podman start for each
// sidecar and the main container. In restricted mode, the managed egress proxy sidecar
// starts first with metadata/private blocks, and all box/service containers get a
// default-drop egress chain permitting only the box private subnet.
func (p *Podman) Start(ctx context.Context, id string, network protocol.NetworkParams) (protocol.StatusResult, error) {
	subnets, err := p.networkSubnets(ctx, networkFor(id))
	if err != nil {
		return protocol.StatusResult{}, err
	}
	var containerFS FirewallSpec
	if network.Mode == spec.NetworkRestricted {
		proxyName := spec.ProxyName(hashOf(id))
		if ok, err := p.exists(ctx, "container", proxyName); err != nil {
			return protocol.StatusResult{}, err
		} else if !ok {
			return protocol.StatusResult{}, spec.PrerequisiteError(fmt.Sprintf("restricted egress proxy %s is missing; run kardus up --recreate", proxyName), nil)
		}
		proxyFS, err := BuildFirewallSpec(network, subnets)
		if err != nil {
			return protocol.StatusResult{}, err
		}
		if err := p.startOne(ctx, proxyName, proxyFS); err != nil {
			return protocol.StatusResult{}, err
		}
		containerFS, err = BuildRestrictedFirewallSpec(subnets)
		if err != nil {
			return protocol.StatusResult{}, err
		}
	} else {
		containerFS, err = BuildFirewallSpec(network, subnets)
		if err != nil {
			return protocol.StatusResult{}, err
		}
	}
	svcs, err := p.sidecars(ctx, id)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	for _, name := range append(svcs, id) {
		if err := p.startOne(ctx, name, containerFS); err != nil {
			return protocol.StatusResult{}, err
		}
	}
	rec, _, err := p.Inspect(ctx, id)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	return protocol.StatusResult{ID: id, Status: rec.Status, Ports: rec.Ports}, nil
}

func (p *Podman) startOne(ctx context.Context, name string, fs FirewallSpec) error {
	ci, ok, err := p.inspectContainer(ctx, name)
	if err != nil {
		return err
	}
	if !ok {
		return spec.UsageError(fmt.Sprintf("container %s does not exist", name), nil)
	}
	if ci.State.Status == "running" {
		return nil
	}
	if ci.State.Status != "initialized" {
		if _, err := p.run(ctx, "init", name); err != nil {
			return spec.PrerequisiteError(fmt.Sprintf("podman init %s", name), err)
		}
	}
	out, err := p.run(ctx, "container", "inspect", "--format", "{{.NetworkSettings.SandboxKey}}", name)
	if err != nil {
		return spec.PrerequisiteError(fmt.Sprintf("find network namespace of %s", name), err)
	}
	netns := strings.TrimSpace(string(out))
	if netns == "" {
		return spec.PrerequisiteError(fmt.Sprintf("container %s has no network namespace; refusing to start without firewall rules", name), nil)
	}
	enc, err := fs.Encode()
	if err != nil {
		return err
	}
	if _, err := p.run(ctx, "unshare", p.SelfPath, "agent", "firewall", "--netns", netns, "--spec", enc); err != nil {
		return spec.PrerequisiteError(fmt.Sprintf("install namespace firewall rules for %s; refusing to start it", name), err)
	}
	if _, err := p.run(ctx, "start", name); err != nil {
		return spec.PrerequisiteError(fmt.Sprintf("podman start %s", name), err)
	}
	return nil
}

func (p *Podman) networkSubnets(ctx context.Context, netName string) ([]string, error) {
	out, err := p.run(ctx, "network", "inspect", netName)
	if err != nil {
		return nil, spec.PrerequisiteError(fmt.Sprintf("inspect box network %s", netName), err)
	}
	var nets []struct {
		Subnets []struct {
			Subnet string `json:"subnet"`
		} `json:"subnets"`
	}
	if err := json.Unmarshal(out, &nets); err != nil {
		return nil, spec.PrerequisiteError("parse podman network inspect", err)
	}
	var subnets []string
	for _, n := range nets {
		for _, s := range n.Subnets {
			subnets = append(subnets, s.Subnet)
		}
	}
	return subnets, nil
}

// Stop stops the main container, then its sidecars and optional restricted proxy.
func (p *Podman) Stop(ctx context.Context, id string, timeoutSec int) error {
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	svcs, err := p.sidecars(ctx, id)
	if err != nil {
		return err
	}
	targets := append([]string{id}, svcs...)
	proxyName := spec.ProxyName(hashOf(id))
	if ok, err := p.exists(ctx, "container", proxyName); err == nil && ok {
		targets = append(targets, proxyName)
	}
	for _, name := range targets {
		if _, err := p.run(ctx, "stop", "--ignore", "--time", strconv.Itoa(timeoutSec), name); err != nil {
			return spec.PrerequisiteError(fmt.Sprintf("podman stop %s", name), err)
		}
	}
	return nil
}

// Remove removes the main container, sidecars, optional proxy, box network, and optionally the
// /workspace volume. "--volumes" removes the anonymous volumes of image VOLUME paths (such as
// redis /data): a new container never gets them back, so they would only fill the disk.
// It never removes a named volume such as /workspace.
func (p *Podman) Remove(ctx context.Context, id string, removeVolume bool) error {
	svcs, err := p.sidecars(ctx, id)
	if err != nil {
		return err
	}
	targets := append([]string{id}, svcs...)
	proxyName := spec.ProxyName(hashOf(id))
	if ok, err := p.exists(ctx, "container", proxyName); err == nil && ok {
		targets = append(targets, proxyName)
	}
	image, imageRef := p.containerImage(ctx, id)
	for _, name := range targets {
		if _, err := p.run(ctx, "rm", "--force", "--ignore", "--volumes", "--time", "10", name); err != nil {
			return spec.PrerequisiteError(fmt.Sprintf("podman rm %s", name), err)
		}
	}
	p.releaseImage(ctx, image, imageRef)
	if ok, err := p.exists(ctx, "network", networkFor(id)); err == nil && ok {
		if _, err := p.run(ctx, "network", "rm", "--force", networkFor(id)); err != nil {
			return spec.PrerequisiteError("remove box network", err)
		}
	}
	if removeVolume {
		if ok, err := p.exists(ctx, "volume", volumeFor(id)); err == nil && ok {
			if _, err := p.run(ctx, "volume", "rm", "--force", volumeFor(id)); err != nil {
				return spec.PrerequisiteError("remove box volume", err)
			}
		}
	}
	return nil
}

// WriteEnv replaces /run/kardus/env (mode 0400, UID 0) on the box tmpfs through exec stdin.
func (p *Podman) WriteEnv(ctx context.Context, id string, lines []string) error {
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return spec.UsageError("env line must be KEY=VALUE", nil)
		}
		if err := spec.ValidateEnvKey(k); err != nil {
			return err
		}
		if err := spec.ValidateEnvValue(k, v); err != nil {
			return err
		}
	}
	data := ""
	if len(lines) > 0 {
		data = strings.Join(lines, "\n") + "\n"
	}
	tmp := EnvFilePath + ".new"
	if _, err := p.Runner.Run(ctx, strings.NewReader(data), "exec", "--interactive", "--user", "0", id, "install", "-m", "0400", "/dev/stdin", tmp); err != nil {
		return spec.PrerequisiteError("write /run/kardus/env (the box image needs the install command)", err)
	}
	if _, err := p.run(ctx, "exec", "--user", "0", id, "mv", "-f", tmp, EnvFilePath); err != nil {
		return spec.PrerequisiteError("replace /run/kardus/env", err)
	}
	return nil
}

// ReadEnv reads /run/kardus/env from inside the box. A missing file yields no entries.
func (p *Podman) ReadEnv(ctx context.Context, id string) ([]EnvVar, error) {
	out, err := p.run(ctx, "exec", "--user", "0", id, "cat", EnvFilePath)
	if err != nil {
		var ce *CommandError
		if errors.As(err, &ce) && ce.ExitCode == 1 {
			return nil, nil
		}
		return nil, spec.PrerequisiteError("read /run/kardus/env", err)
	}
	return ParseEnvFile(out), nil
}

// ParseEnvFile parses strict KEY=VALUE lines and skips malformed lines. It splits on "\n"
// only, so a value keeps a trailing "\r" and no line length limit drops later entries.
func ParseEnvFile(data []byte) []EnvVar {
	var vars []EnvVar
	for line := range strings.SplitSeq(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || spec.ValidateEnvKey(k) != nil {
			continue
		}
		vars = append(vars, EnvVar{Key: k, Value: v})
	}
	return vars
}

// ExecArgs builds "podman exec" arguments: env keys only, never values.
func ExecArgs(id string, o ExecOptions) []string {
	args := []string{"exec", "--interactive"}
	if o.TTY {
		args = append(args, "--tty")
	}
	if o.Workdir != "" {
		args = append(args, "--workdir", o.Workdir)
	}
	for _, e := range o.Env {
		args = append(args, "--env", e.Key)
	}
	if o.AgentSocket != "" {
		args = append(args, "--env", "SSH_AUTH_SOCK="+o.AgentSocket)
	}
	args = append(args, id)
	return append(args, o.Command...)
}

// Exec runs a command in the box and returns its exit code. Env values travel only in
// the podman child process environment (docs/04-cli-and-host-protocol.md section 4.1).
func (p *Podman) Exec(ctx context.Context, id string, o ExecOptions) (int, error) {
	bin := p.Binary
	if bin == "" {
		bin = "podman"
	}
	mk := p.ExecCommand
	if mk == nil {
		mk = exec.CommandContext
	}
	env := os.Environ()
	safe, skipped := SplitHostSafeEnv(o.Env, env)
	if len(skipped) > 0 && o.Stderr != nil {
		fmt.Fprintf(o.Stderr, "kardus: not passing %s through podman exec (reserved for the host process); read them from %s inside the box\n",
			strings.Join(skipped, ", "), EnvFilePath)
	}
	var token string
	if o.StopOnCancel {
		token = rand.Text()
		safe = append(safe, EnvVar{Key: ExecTokenEnv, Value: token})
	}
	o.Env = safe
	cmd := mk(ctx, bin, ExecArgs(id, o)...)
	for _, e := range safe {
		env = append(env, e.Key+"="+e.Value)
	}
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	err := cmd.Run()
	if token != "" && ctx.Err() != nil {
		p.stopTagged(token)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return spec.ExitRunSetup, spec.PrerequisiteError("run podman exec", err)
	}
	return 0, nil
}

// stopTagged stops the box processes tagged with token. It re-executes the agent under
// "podman unshare": the host user can signal box processes but cannot read their
// /proc/<pid>/environ, while root in the rootless user namespace can. It uses its own
// context because the request context has ended.
func (p *Podman) stopTagged(token string) {
	if p.SelfPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = p.run(ctx, "unshare", p.SelfPath, "agent", "exec-stop", "--token", token)
}

// FirewallMissing lists running Kardus containers whose namespace lacks the Kardus table.
func (p *Podman) FirewallMissing(ctx context.Context) ([]string, error) {
	entries, err := p.ps(ctx, "status=running")
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, e := range entries {
		if len(e.Names) == 0 {
			continue
		}
		name := e.Names[0]
		out, err := p.run(ctx, "container", "inspect", "--format", "{{.NetworkSettings.SandboxKey}}", name)
		netns := strings.TrimSpace(string(out))
		if err != nil || netns == "" {
			missing = append(missing, name)
			continue
		}
		if _, err := p.run(ctx, "unshare", p.SelfPath, "agent", "firewall", "--check", "--netns", netns); err != nil {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	return missing, nil
}

// PodmanVersion returns the podman client version and parsed host facts for host.info.
func (p *Podman) PodmanVersion(ctx context.Context) (version string, rootless bool, controllers []string, cgroupVersion int, selinux bool, err error) {
	info, err := p.info(ctx)
	if err != nil {
		return "", false, nil, 0, false, err
	}
	cg := 1
	if info.Host.CgroupVersion == "v2" {
		cg = 2
	}
	return info.Version.Version, info.Host.Security.Rootless, info.Host.CgroupControllers, cg, info.Host.Security.SELinuxEnabled, nil
}
