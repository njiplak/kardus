package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/scheduler"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

// boxTarget is a resolved box plus its placement rules.
type boxTarget struct {
	lc  *config.LoadedConfig
	box *config.ResolvedBox
	sel *scheduler.Selector
}

func (b *boxTarget) id() string { return b.box.Identity.ContainerName() }

// resolveBox merges manifests for one box and prepares host selection.
func (a *app) resolveBox(name string) (*boxTarget, error) {
	lc, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	if lc.Global == nil || lc.Global.Owner == "" {
		return nil, spec.UsageError("global owner is unset; run kardus init or kardus host add first", nil)
	}
	box, err := lc.ResolveBox(name, a.flags.GlobalOnly, config.CLIOverrides{Host: a.flags.Host})
	if err != nil {
		return nil, err
	}
	sel := &scheduler.Selector{Hosts: lc.Global.Hosts, Cache: scheduler.LoadCache(a.paths.PlacementCacheFile())}
	if a.interactive() {
		sel.Prompt = a.chooseHost
	}
	return &boxTarget{lc: lc, box: box, sel: sel}, nil
}

func (a *app) chooseHost(box string, candidates []string) (string, error) {
	fmt.Fprintf(a.io.Err, "Box %q matches more than one host:\n", box)
	for i, c := range candidates {
		fmt.Fprintf(a.io.Err, "  %d) %s\n", i+1, c)
	}
	ans, err := a.readLine("Choose a host (number or name): ")
	if err != nil {
		return "", err
	}
	for i, c := range candidates {
		if ans == c || ans == fmt.Sprint(i+1) {
			return c, nil
		}
	}
	return "", spec.UsageError(fmt.Sprintf("invalid host choice %q", ans), nil)
}

// located is an existing box found on a host.
type located struct {
	host string
	rpc  *hostclient.RPC
	rec  protocol.BoxRecord
}

// findExisting searches the placement candidates (cached host first) for the box.
// It returns nil when the box exists nowhere and fails when a candidate does not answer.
func (a *app) findExisting(ctx context.Context, bt *boxTarget, p *pool) (*located, error) {
	names, _, err := scheduler.Candidates(bt.box, bt.lc.Global.Hosts)
	if err != nil {
		return nil, err
	}
	if cached, ok := bt.sel.Cache.Entries[bt.box.Identity.Hash()]; ok && slices.Contains(names, cached) {
		names = append([]string{cached}, slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == cached })...)
	}
	var found *located
	_, _, err = scheduler.Locate(ctx, names, func(ctx context.Context, host string) (bool, error) {
		rpc, err := p.get(ctx, host)
		if err != nil {
			return false, err
		}
		var res protocol.BoxInspectResult
		if err := rpc.Call(ctx, protocol.MethodBoxInspect, protocol.BoxIDParams{ID: bt.id()}, &res); err != nil {
			return false, err
		}
		if res.Found {
			found = &located{host: host, rpc: rpc, rec: res.Box}
		}
		return res.Found, nil
	})
	if err != nil {
		return nil, err
	}
	if found != nil {
		_ = bt.sel.Remember(bt.box, found.host)
	}
	return found, nil
}

// requireExisting is findExisting for commands that need a created box.
func (a *app) requireExisting(ctx context.Context, bt *boxTarget, p *pool) (*located, error) {
	loc, err := a.findExisting(ctx, bt, p)
	if err != nil {
		return nil, err
	}
	if loc == nil {
		return nil, spec.UsageError(fmt.Sprintf("box %q does not exist yet; run kardus up %s", bt.box.Identity.Box, bt.box.Identity.Box), nil)
	}
	return loc, nil
}

// ensureTrust checks project env names and network.allow domains against trust.json.
// Scripted modes fail with exit code 3. Interactive mode asks once and stores approval
// (docs/03-config-kardus-yml.md section 7).
func (a *app) ensureTrust(req config.TrustRequirements) error {
	if len(req.EnvNames) == 0 && len(req.NetworkAllow) == 0 {
		return nil
	}
	ts, err := config.LoadTrustStore(a.paths.TrustStoreFile())
	if err != nil {
		return err
	}
	missingEnv, missingAllow := ts.Check(req)
	if len(missingEnv) == 0 && len(missingAllow) == 0 {
		return nil
	}
	if !a.interactive() {
		return ts.RequireApproved(req)
	}
	fmt.Fprintf(a.io.Err, "The project manifest in %s requests:\n", req.RepoPath)
	if len(missingEnv) > 0 {
		fmt.Fprintf(a.io.Err, "  workstation env values: %s\n", strings.Join(missingEnv, ", "))
	}
	if len(missingAllow) > 0 {
		fmt.Fprintf(a.io.Err, "  network.allow egress:   %s\n", strings.Join(missingAllow, ", "))
	}
	ok, err := a.confirm("Approve and remember for this repository?")
	if err != nil {
		return err
	}
	if !ok {
		return spec.PolicyError("project trust approval declined", nil)
	}
	return ts.Approve(req)
}

// collectEnv resolves the box env into validated KEY=VALUE lines for /run/kardus/env.
// Bare names read the workstation environment; env_file entries come first so explicit
// env entries override them.
func (a *app) collectEnv(bt *boxTarget) ([]string, error) {
	order := []string{}
	values := map[string]string{}
	set := func(k, v string) {
		if _, ok := values[k]; !ok {
			order = append(order, k)
		}
		values[k] = v
	}
	if bt.box.EnvFile != "" {
		base := bt.lc.ProjectDir
		if bt.box.Identity.Scope == spec.ScopeGlobal || base == "" {
			base = filepath.Dir(bt.lc.GlobalPath)
		}
		bindings, err := config.LoadEnvFile(base, bt.box.EnvFile)
		if err != nil {
			return nil, err
		}
		for _, b := range bindings {
			set(b.Key, b.Value)
		}
	}
	for _, b := range bt.box.Env {
		if b.HasValue {
			set(b.Key, b.Value)
			continue
		}
		v, ok := os.LookupEnv(b.Key)
		if !ok {
			a.warnf("env %s is not set on this workstation; it is not sent to the box", b.Key)
			continue
		}
		if err := spec.ValidateEnvValue(b.Key, v); err != nil {
			return nil, err
		}
		set(b.Key, v)
	}
	lines := make([]string, 0, len(order))
	for _, k := range order {
		lines = append(lines, k+"="+values[k])
	}
	return lines, nil
}

// specInput rebuilds the canonical spec_hash input stored in the host state file so a
// later kardus up can name the changed creation-time fields.
func specInput(box *config.ResolvedBox) spec.SpecHashInput {
	in := spec.SpecHashInput{
		Image:        box.Image,
		CPUs:         box.CPUs,
		MemoryBytes:  box.MemoryBytes,
		PIDsLimit:    box.PIDsLimit,
		GPUs:         box.GPUs,
		ShmSizeBytes: box.ShmSizeBytes,
		Ports:        box.Ports,
		Network: spec.NetworkHashInput{
			Mode:          box.Network.Mode,
			Allow:         box.Network.Allow,
			BlockMetadata: box.Network.BlockMetadata,
			BlockPrivate:  box.Network.BlockPrivate,
		},
	}
	if len(box.Services) > 0 {
		in.Services = map[string]spec.ServiceHashInput{}
		for n, s := range box.Services {
			env := make([]string, 0, len(s.Env))
			for _, e := range s.Env {
				env = append(env, e.Key+"="+e.Value)
			}
			slices.Sort(env)
			in.Services[n] = spec.ServiceHashInput{Image: s.Image, CPUs: s.CPUs, MemoryBytes: s.MemoryBytes, PIDsLimit: s.PIDsLimit, Env: env}
		}
	}
	return in
}

// changedFields lists top-level spec_hash fields that differ between two stored specs.
func changedFields(oldRaw json.RawMessage, cur spec.SpecHashInput) []string {
	curRaw, _ := json.Marshal(cur)
	var o, n map[string]any
	if len(oldRaw) == 0 || json.Unmarshal(oldRaw, &o) != nil || json.Unmarshal(curRaw, &n) != nil {
		return nil
	}
	var out []string
	for k := range n {
		if !reflect.DeepEqual(o[k], n[k]) {
			out = append(out, k)
		}
	}
	for k := range o {
		if _, ok := n[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// createParams builds the box.create request.
func createParams(box *config.ResolvedBox, allowUnlimited bool) (protocol.BoxCreateParams, error) {
	raw, err := json.Marshal(specInput(box))
	if err != nil {
		return protocol.BoxCreateParams{}, err
	}
	p := protocol.BoxCreateParams{
		Scope: box.Identity.Scope, Owner: box.Identity.Owner, Project: box.Identity.Project,
		ProjectID: box.Identity.ProjectID, Box: box.Identity.Box, Template: box.Template,
		Image: box.Image, SpecHash: box.SpecHash, CPUs: box.CPUs, Memory: box.Memory,
		PIDsLimit: box.PIDsLimit, GPUs: box.GPUs, ShmSize: box.ShmSize, Ports: box.Ports,
		Network: protocol.NetworkParams{
			Mode: box.Network.Mode, Allow: box.Network.Allow,
			BlockMetadata: box.Network.BlockMetadata, BlockPrivate: box.Network.BlockPrivate,
		},
		Shell: box.Shell, Workdir: box.Workdir, IdleTimeout: box.IdleTimeout.String(),
		AllowUnlimited: allowUnlimited, Spec: raw,
	}
	if box.IdleTimeout == 0 {
		p.IdleTimeout = "0"
	}
	if len(box.Services) > 0 {
		p.Services = map[string]protocol.ServiceParams{}
		for n, s := range box.Services {
			env := make([]string, 0, len(s.Env))
			for _, e := range s.Env {
				env = append(env, e.Key+"="+e.Value)
			}
			p.Services[n] = protocol.ServiceParams{Image: s.Image, CPUs: s.CPUs, Memory: s.Memory, PIDsLimit: s.PIDsLimit, Env: env}
		}
	}
	return p, nil
}

// execResult is the outcome of one "agent exec" stream.
type execResult struct {
	Code int
	// Started is true once the banner arrived, so the command itself ran.
	Started bool
}

// agentExec runs "agent exec --req <base64url>" without a TTY, discards noise before the
// banner, and streams the command output (docs/04-cli-and-host-protocol.md section 4.1).
func (a *app) agentExec(ctx context.Context, target string, req protocol.ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (execResult, error) {
	enc, err := protocol.EncodeExecRequest(req)
	if err != nil {
		return execResult{}, err
	}
	args, err := hostclient.AgentArgs(version.Version, "agent", "exec", "--req", enc)
	if err != nil {
		return execResult{}, err
	}
	st, err := a.tr.OpenStream(ctx, target, args, stderr)
	if err != nil {
		return execResult{}, err
	}
	defer st.Close()
	if stdin != nil {
		go func() {
			_, _ = io.Copy(st.Stdin(), stdin)
			_ = st.Stdin().Close()
		}()
	} else {
		_ = st.Stdin().Close()
	}
	r := bufio.NewReader(st.Stdout())
	if _, err := protocol.ReadBanner(r); err != nil {
		waitErr := st.Wait()
		code := transport.ExitCode(waitErr)
		if code == 127 {
			return execResult{}, &hostclient.AgentMissingError{Target: target, Version: version.Version}
		}
		return execResult{}, spec.TransportError(fmt.Sprintf("host agent exec on %s did not start (exit %d)", target, code), err)
	}
	if _, err := io.Copy(stdout, r); err != nil {
		return execResult{Started: true}, err
	}
	return execResult{Code: transport.ExitCode(st.Wait()), Started: true}, nil
}

// silentExit returns a Silent error carrying a command exit code.
func silentExit(code int, msg string) error {
	if code == 0 {
		return nil
	}
	return &spec.Error{Code: code, Category: "remote_exit", Message: msg, Silent: true}
}
