package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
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
	lc         *config.LoadedConfig
	box        *config.ResolvedBox
	sel        *scheduler.Selector
	dynamic    bool  // true for boxes not declared in manifests (e.g. created via kardus clone)
	unknownErr error // original unknown-box error to return if not found on any host
}

func (b *boxTarget) id() string { return b.box.Identity.ContainerName() }

// resolveBox merges manifests for one declared box and prepares host selection.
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

// resolveExistingBox resolves a declared box from manifests, or falls back to a dynamic
// box identity (such as a box created with kardus clone) so commands operating on
// existing boxes work even when the cloned box is not listed in kardus.yml.
func (a *app) resolveExistingBox(name string) (*boxTarget, error) {
	lc, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	if lc.Global == nil || lc.Global.Owner == "" {
		return nil, spec.UsageError("global owner is unset; run kardus init or kardus host add first", nil)
	}
	sel := &scheduler.Selector{Hosts: lc.Global.Hosts, Cache: scheduler.LoadCache(a.paths.PlacementCacheFile())}
	if a.interactive() {
		sel.Prompt = a.chooseHost
	}
	box, err := lc.ResolveBox(name, a.flags.GlobalOnly, config.CLIOverrides{Host: a.flags.Host})
	if err == nil {
		return &boxTarget{lc: lc, box: box, sel: sel}, nil
	}
	if name == "" || spec.ValidateName("box", name) != nil || len(lc.Global.Hosts) == 0 ||
		spec.ExitCode(err) != spec.ExitUsageConfig ||
		(!strings.HasPrefix(err.Error(), "unknown box ") && !strings.HasPrefix(err.Error(), "unknown global box ")) {
		return nil, err
	}

	ident := spec.Identity{Scope: spec.ScopeGlobal, Owner: lc.Global.Owner, Box: name}
	if !a.flags.GlobalOnly && lc.Project != nil {
		ident.Scope = spec.ScopeProject
		ident.Project = lc.Project.Project
		ident.ProjectID = lc.ProjectID
	}
	dynBox := &config.ResolvedBox{
		Identity: ident,
		Host:     cmp.Or(a.flags.Host, os.Getenv("KARDUS_HOST")),
		Runtime:  "podman",
		Shell:    "/bin/bash",
		Workdir:  "/workspace",
		Sync: config.ResolvedSync{
			Mode:         "manual",
			BranchPrefix: "ai/",
			Exclude:      []string{".git", "node_modules", ".venv", "dist"},
		},
	}
	return &boxTarget{lc: lc, box: dynBox, sel: sel, dynamic: true, unknownErr: err}, nil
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
	loc, err := a.findDeclaredOrDynamic(ctx, bt, p)
	if err != nil {
		// A mistyped name probes every host. An unreachable host must not turn a usage
		// error (exit 2) into a transport error (exit 4).
		if bt.dynamic && bt.unknownErr != nil && spec.ExitCode(err) == spec.ExitTransport {
			return nil, spec.UsageError(fmt.Sprintf("%v (not every host answered: %v)", bt.unknownErr, err), nil).
				WithReason(spec.ReasonBoxNotFound, "list boxes with: kardus ls --all")
		}
		return nil, err
	}
	if loc == nil {
		if bt.dynamic && bt.unknownErr != nil {
			return nil, spec.UsageError(bt.unknownErr.Error(), nil).WithReason(spec.ReasonBoxNotFound, "list boxes with: kardus ls --all")
		}
		return nil, spec.UsageError(fmt.Sprintf("box %q does not exist yet; run kardus up %s", bt.box.Identity.Box, bt.box.Identity.Box), nil).
			WithReason(spec.ReasonBoxNotFound, "run: kardus up "+bt.box.Identity.Box)
	}
	if bt.dynamic && loc.rec.State != nil && len(loc.rec.State.CreateParams) > 0 {
		// Use the workdir and shell the box was created with (for a clone, its source's).
		var cp protocol.BoxCreateParams
		if json.Unmarshal(loc.rec.State.CreateParams, &cp) == nil {
			bt.box.Workdir = cmp.Or(cp.Workdir, bt.box.Workdir)
			bt.box.Shell = cmp.Or(cp.Shell, bt.box.Shell)
		}
	}
	return loc, nil
}

// boxNotRunning is the error of commands that need a running box.
func boxNotRunning(bt *boxTarget, loc *located) error {
	return spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up %s first", bt.box.Identity.Box, loc.rec.Status, bt.box.Identity.Box), nil).
		WithReason(spec.ReasonBoxStopped, "run: kardus up "+bt.box.Identity.Box)
}

// findDeclaredOrDynamic is findExisting, plus the global scope for a dynamic project name.
func (a *app) findDeclaredOrDynamic(ctx context.Context, bt *boxTarget, p *pool) (*located, error) {
	loc, err := a.findExisting(ctx, bt, p)
	if err != nil || loc != nil || !bt.dynamic || bt.box.Identity.Scope != spec.ScopeProject || a.flags.GlobalOnly {
		return loc, err
	}
	orig := bt.box.Identity
	bt.box.Identity = spec.Identity{Scope: spec.ScopeGlobal, Owner: orig.Owner, Box: orig.Box}
	loc, err = a.findExisting(ctx, bt, p)
	if err != nil || loc == nil {
		bt.box.Identity = orig
	}
	return loc, err
}

// ensureTrust checks project env names, network.allow domains, and the local manifest
// content against trust.json.
// Scripted modes fail with exit code 3. Interactive mode asks once and stores approval
// (docs/03-config-kardus-yml.md section 7).
func (a *app) ensureTrust(req config.TrustRequirements) error {
	if len(req.EnvNames) == 0 && len(req.NetworkAllow) == 0 && req.LocalSHA256 == "" {
		return nil
	}
	ts, err := config.LoadTrustStore(a.paths.TrustStoreFile())
	if err != nil {
		return err
	}
	missingEnv, missingAllow := ts.Check(req)
	localPending := ts.LocalPending(req)
	if len(missingEnv) == 0 && len(missingAllow) == 0 && !localPending {
		return nil
	}
	if !a.interactive() {
		return ts.RequireApproved(req)
	}
	if len(missingEnv) > 0 || len(missingAllow) > 0 {
		fmt.Fprintf(a.io.Err, "The project manifest in %s requests:\n", req.RepoPath)
	}
	if len(missingEnv) > 0 {
		fmt.Fprintf(a.io.Err, "  workstation env values: %s\n", strings.Join(missingEnv, ", "))
	}
	if len(missingAllow) > 0 {
		fmt.Fprintf(a.io.Err, "  network.allow egress:   %s\n", strings.Join(missingAllow, ", "))
	}
	if localPending {
		fmt.Fprintf(a.io.Err, "The local manifest %s is new or changed and sets:\n", req.LocalPath)
		for _, f := range req.LocalFields {
			fmt.Fprintf(a.io.Err, "  %s\n", f)
		}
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

// trustPending reports whether req needs an approval that kardus up would ask for. It
// never prompts.
func (a *app) trustPending(req config.TrustRequirements) (bool, error) {
	if len(req.EnvNames) == 0 && len(req.NetworkAllow) == 0 && req.LocalSHA256 == "" {
		return false, nil
	}
	ts, err := config.LoadTrustStore(a.paths.TrustStoreFile())
	if err != nil {
		return false, err
	}
	missingEnv, missingAllow := ts.Check(req)
	return len(missingEnv) > 0 || len(missingAllow) > 0 || ts.LocalPending(req), nil
}

// missingEnv lists the bare env names of a box that the workstation does not set.
func missingEnv(box *config.ResolvedBox) []string {
	out := []string{}
	for _, b := range box.Env {
		if _, ok := os.LookupEnv(b.Key); !b.HasValue && !ok {
			out = append(out, b.Key)
		}
	}
	return out
}

// declaredEnv checks trust and resolves /run/kardus/env lines for a command that
// recreates a box container (rollback, clone), whose tmpfs then starts empty. Call it
// before the host changes anything, so a trust refusal leaves the box as it was. A
// dynamic box has no env config, like kardus sh on it, so ok is false.
func (a *app) declaredEnv(bt *boxTarget) (lines []string, ok bool, err error) {
	if bt.dynamic {
		return nil, false, nil
	}
	if err := a.ensureTrust(bt.box.Trust); err != nil {
		return nil, false, err
	}
	if lines, err = a.collectEnv(bt); err != nil {
		return nil, false, err
	}
	return lines, true, nil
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
		// envFilePath also tells tar sync which file to leave out of /workspace.
		bindings, err := config.LoadEnvFile("", envFilePath(bt))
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
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = st.Close()
		case <-doneWatch:
		}
	}()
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
