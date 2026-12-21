package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/scheduler"
	"ilzam.dev/kardus/internal/spec"
)

type upOptions struct {
	recreate       bool
	retryHooks     bool
	allowUnlimited bool
	dryRun         bool
}

func newUpCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var o upOptions
	cmd := &cobra.Command{
		Use:   "up [box]",
		Short: "Create or start a box and sidecars",
		Example: `  kardus up dev
  kardus up dev --json
  kardus up dev --dry-run --json      # what would happen, changes nothing
  kardus up dev --recreate            # apply a changed spec, keeps /workspace`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runUp(cmd.Context(), firstArg(args), o)
		},
	}
	cmd.Flags().BoolVar(&o.recreate, "recreate", false, "Recreate the container when its spec changed (keeps /workspace)")
	cmd.Flags().BoolVar(&o.retryHooks, "retry-hooks", false, "Run on_create commands again")
	cmd.Flags().BoolVar(&o.allowUnlimited, "allow-unlimited", false, "Create the box even when a mandatory cgroup limit cannot apply")
	cmd.Flags().BoolVar(&o.dryRun, "dry-run", false, "Print what kardus up would do without changing the box or any host")
	return cmd
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// upResult is the --json output of kardus up.
type upResult struct {
	Box         string            `json:"box"`
	ID          string            `json:"id"`
	Host        string            `json:"host"`
	Status      string            `json:"status"`
	Created     bool              `json:"created"`
	Recreated   bool              `json:"recreated"`
	Drift       []string          `json:"drift,omitempty"`
	ImageDigest string            `json:"image_digest,omitempty"`
	Ports       map[string]string `json:"ports,omitempty"`
	HooksRun    bool              `json:"hooks_run"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// runUp follows the lifecycle order in docs/04-cli-and-host-protocol.md section 2.3.
func (a *app) runUp(ctx context.Context, name string, o upOptions) error {
	bt, err := a.resolveBox(name)
	if err != nil {
		return err
	}
	if o.dryRun {
		return a.runUpDryRun(ctx, bt, o)
	}
	box := bt.box
	res := upResult{Box: box.Identity.Box, ID: bt.id()}
	if err := a.ensureTrust(box.Trust); err != nil {
		return err
	}
	envLines, err := a.collectEnv(bt)
	if err != nil {
		return err
	}

	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()

	loc, err := a.findExisting(ctx, bt, p)
	if err != nil {
		if spec.ExitCode(err) == spec.ExitTransport {
			return spec.TransportError("refusing to create a possible duplicate box", err).
				WithReason(spec.ReasonHostUnreachable, "pass --host <name> to choose the host explicitly, or run: kardus host check")
		}
		return err
	}
	host, err := a.placeBox(ctx, bt, p, loc)
	if err != nil {
		return err
	}
	res.Host = host
	rpc, err := p.get(ctx, host)
	if err != nil {
		return err
	}
	if !rpc.Hello.Daemon {
		for _, w := range config.Layer1Warnings(box, bt.lc.Global) {
			a.warnf("%s", w)
		}
	}

	var existing *protocol.BoxRecord
	if loc != nil {
		existing = &loc.rec
	}
	if existing != nil && existing.SpecHash != box.SpecHash {
		var old []byte
		if existing.State != nil {
			old = existing.State.Spec
		}
		res.Drift = changedFields(old, specInput(box))
		fields := "unknown fields"
		if len(res.Drift) > 0 {
			fields = strings.Join(res.Drift, ", ")
		}
		a.infof("Box %s spec changed (%s).", box.Identity.Box, fields)
		recreate := o.recreate
		if !recreate && a.interactive() {
			if recreate, err = a.confirm("Recreate the container now? /workspace is kept"); err != nil {
				return err
			}
		}
		if recreate {
			if err := rpc.Call(ctx, protocol.MethodBoxRemove, protocol.BoxRemoveParams{ID: bt.id()}, nil); err != nil {
				return err
			}
			existing = nil
			res.Recreated = true
		} else {
			a.warnf("keeping the existing container; run kardus up --recreate to apply the new spec")
		}
	}

	if existing == nil {
		a.infof("Creating box %s on %s (pulling images if not cached)...", box.Identity.Box, host)
		params, err := createParams(box, o.allowUnlimited)
		if err != nil {
			return err
		}
		var cr protocol.BoxCreateResult
		if err := rpc.Call(ctx, protocol.MethodBoxCreate, params, &cr); err != nil {
			return err
		}
		res.Created = true
		res.ImageDigest = cr.ImageDigest
		for _, w := range cr.Warnings {
			a.warnf("%s", w)
		}
	} else {
		res.ImageDigest = existing.ImageDigest
	}
	if err := bt.sel.Remember(box, host); err != nil {
		a.warnf("cannot update placement cache: %v", err)
	}

	idle := "0"
	if box.IdleTimeout > 0 {
		idle = box.IdleTimeout.String()
	}
	a.infof("Starting box %s on %s and installing namespace firewall...", box.Identity.Box, host)
	var started protocol.StatusResult
	if err := rpc.Call(ctx, protocol.MethodBoxStart, protocol.BoxStartParams{ID: bt.id(), IdleTimeout: idle}, &started); err != nil {
		return err
	}
	res.Status, res.Ports = started.Status, started.Ports
	if err := rpc.Call(ctx, protocol.MethodBoxEnvWrite, protocol.BoxEnvWriteParams{ID: bt.id(), Env: envLines}, nil); err != nil {
		return err
	}

	// Hooks run only after the initial sync, so OnCreateDone also covers boxes whose state
	// file predates InitialSyncDone.
	syncDone := existing != nil && existing.State != nil && (existing.State.InitialSyncDone || existing.State.OnCreateDone)
	needSync := box.Sync.Mode == "push-on-up" || (box.Sync.Mode == "git" && (res.Created || !syncDone))
	if needSync {
		a.infof("Syncing workspace (%s)...", box.Sync.Mode)
		// syncOnUp reports its warnings through warnf too.
		if _, err := a.syncOnUp(ctx, bt, rpc.Target()); err != nil {
			return err
		}
		if box.Sync.Mode == "git" {
			done := true
			if err := rpc.Call(ctx, protocol.MethodBoxStateUpdate, protocol.BoxStateUpdateParams{ID: bt.id(), InitialSyncDone: &done}, nil); err != nil {
				// The push already succeeded. An older host agent rejects this field, and
				// failing here would block every git-mode up until the agent is upgraded.
				a.warnf("cannot record the initial sync on %s (upgrade the host agent): %v", host, err)
			}
		}
	}

	hooksDone := existing != nil && existing.State != nil && existing.State.OnCreateDone
	if len(box.OnCreate) > 0 && (!hooksDone || o.retryHooks) {
		if err := a.runHooks(ctx, bt, host, rpc.Target()); err != nil {
			return err
		}
		done := true
		if err := rpc.Call(ctx, protocol.MethodBoxStateUpdate, protocol.BoxStateUpdateParams{ID: bt.id(), OnCreateDone: &done}, nil); err != nil {
			return err
		}
		res.HooksRun = true
	}

	if a.flags.JSON {
		res.Warnings = a.warnings()
		return a.printJSON(res)
	}
	verb := "Started"
	if res.Created {
		verb = "Created"
	}
	fmt.Fprintf(a.io.Out, "%s box %s (%s) on %s: %s\n", verb, res.Box, res.ID, host, res.Status)
	ports := make([]string, 0, len(res.Ports))
	for k := range res.Ports {
		ports = append(ports, k)
	}
	slices.Sort(ports)
	for _, k := range ports {
		fmt.Fprintf(a.io.Out, "  port %s -> %s on %s\n", k, res.Ports[k], host)
	}
	return nil
}

// upPlan is the --dry-run output of kardus up.
type upPlan struct {
	Box    string `json:"box"`
	ID     string `json:"id"`
	Host   string `json:"host"`
	Exists bool   `json:"exists"`
	// Status is the current box status, or "not_created".
	Status string `json:"status"`
	// Action is create, recreate, start, or none (already running; kardus up only
	// rewrites /run/kardus/env and runs any sync below).
	Action                string   `json:"action"`
	DriftDetected         bool     `json:"drift_detected"`
	Drift                 []string `json:"drift"`
	TrustApprovalRequired bool     `json:"trust_approval_required"`
	MissingEnv            []string `json:"missing_env"`
	SyncMode              string   `json:"sync_mode"`
	WouldSync             bool     `json:"would_sync"`
	WouldRunHooks         bool     `json:"would_run_hooks"`
}

// runUpDryRun reports what runUp would do. It only reads: it never prompts, never
// installs a host agent, and never changes a box, the trust store, or the placement cache.
func (a *app) runUpDryRun(ctx context.Context, bt *boxTarget, o upOptions) error {
	box := bt.box
	bt.sel.Prompt = nil
	plan := upPlan{Box: box.Identity.Box, ID: bt.id(), Status: "not_created", Drift: []string{}, MissingEnv: missingEnv(box), SyncMode: box.Sync.Mode}
	pending, err := a.trustPending(box.Trust)
	if err != nil {
		return err
	}
	plan.TrustApprovalRequired = pending
	if box.EnvFile != "" {
		if _, err := config.LoadEnvFile("", envFilePath(bt)); err != nil {
			return err
		}
	}

	p := a.newPool(bt.lc.Global.Hosts)
	p.readOnly = true
	defer p.close()
	loc, err := a.findExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	if plan.Host, err = a.placeBox(ctx, bt, p, loc); err != nil {
		return err
	}
	if rpc, ok := p.conns[plan.Host]; !ok || !rpc.Hello.Daemon {
		for _, w := range config.Layer1Warnings(box, bt.lc.Global) {
			a.warnf("%s", w)
		}
	}

	existing := loc != nil
	var state *protocol.BoxState
	plan.Action = "create"
	if existing {
		plan.Exists, plan.Status, state = true, loc.rec.Status, loc.rec.State
		plan.Action = "start"
		if loc.rec.Status == "running" {
			plan.Action = "none"
		}
		if loc.rec.SpecHash != box.SpecHash {
			plan.DriftDetected = true
			var old []byte
			if state != nil {
				old = state.Spec
			}
			plan.Drift = nonNil(changedFields(old, specInput(box)))
			if o.recreate {
				plan.Action, existing, state = "recreate", false, nil
			} else {
				a.warnf("the box spec changed; kardus up keeps the existing container unless you pass --recreate")
			}
		}
	}
	syncDone := existing && state != nil && (state.InitialSyncDone || state.OnCreateDone)
	plan.WouldSync = box.Sync.Mode == "push-on-up" || (box.Sync.Mode == "git" && !syncDone)
	hooksDone := existing && state != nil && state.OnCreateDone
	plan.WouldRunHooks = len(box.OnCreate) > 0 && (!hooksDone || o.retryHooks)

	if a.flags.JSON {
		return a.printJSON(plan)
	}
	fmt.Fprintf(a.io.Out, "Dry run: kardus up %s would %s box %s (%s) on %s\n", box.Identity.Box, plan.Action, box.Identity.Box, plan.ID, plan.Host)
	if plan.DriftDetected {
		fmt.Fprintf(a.io.Out, "  spec changed: %s\n", cmp.Or(strings.Join(plan.Drift, ", "), "unknown fields"))
	}
	if plan.TrustApprovalRequired {
		fmt.Fprintln(a.io.Out, "  needs trust approval in a terminal first")
	}
	if len(plan.MissingEnv) > 0 {
		fmt.Fprintf(a.io.Out, "  env not set on this workstation: %s\n", strings.Join(plan.MissingEnv, ", "))
	}
	fmt.Fprintf(a.io.Out, "  sync (%s): %v, on_create hooks: %v\n", plan.SyncMode, plan.WouldSync, plan.WouldRunHooks)
	return nil
}

// placeBox picks the host for a box: the host that already has it, the least loaded
// matching host for host: auto, or the configured placement. It then checks the host
// policy.
func (a *app) placeBox(ctx context.Context, bt *boxTarget, p *pool, loc *located) (string, error) {
	box := bt.box
	var host string
	if loc != nil {
		host = loc.host
	} else if box.Host == "auto" {
		candidates, _, err := scheduler.Candidates(box, bt.lc.Global.Hosts)
		if err != nil {
			return "", err
		}
		stats := make(map[string]protocol.HostStats, len(candidates))
		for _, cand := range candidates {
			crpc, err := p.get(ctx, cand)
			if err != nil {
				return "", err
			}
			var st protocol.HostStats
			if err := crpc.Call(ctx, protocol.MethodHostStats, nil, &st); err != nil {
				return "", err
			}
			stats[cand] = st
		}
		placement, err := scheduler.SelectAuto(box, bt.lc.Global.Hosts, stats)
		if err != nil {
			return "", err
		}
		host = placement.HostName
	} else {
		placement, err := bt.sel.Select(box)
		if err != nil {
			return "", err
		}
		host = placement.HostName
	}
	if err := config.ValidateAgainstHostPolicy(box, host, bt.lc.Global.Hosts[host]); err != nil {
		return "", err
	}
	return host, nil
}

// runHooks runs each on_create command inside the box container (docs/03 section 7).
func (a *app) runHooks(ctx context.Context, bt *boxTarget, host, target string) error {
	out := a.io.Out
	if a.flags.JSON {
		out = a.io.Err
	}
	for _, c := range bt.box.OnCreate {
		a.infof("on_create: %s", c)
		r, err := a.agentExec(ctx, target, protocol.ExecRequest{
			Kind: protocol.ExecKindRun, BoxID: bt.id(), Workdir: bt.box.Workdir,
			Command: []string{"/bin/sh", "-c", c}, LoadSecrets: true,
		}, nil, out, a.io.Err)
		if err != nil {
			return err
		}
		if r.Code != 0 {
			return &spec.Error{
				Code:     spec.ExitGeneral,
				Category: "hook_failed",
				Message:  fmt.Sprintf("on_create command %q failed with exit code %d on %s; the box is kept, fix the command and run kardus up --retry-hooks", c, r.Code, host),
			}
		}
	}
	return nil
}
