package cli

import (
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
}

func newUpCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var o upOptions
	cmd := &cobra.Command{
		Use:   "up [box]",
		Short: "Create or start a box and sidecars",
		Args:  cobra.MaximumNArgs(1),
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
	box := bt.box
	res := upResult{Box: box.Identity.Box, ID: bt.id()}
	for _, w := range config.Layer1Warnings(box, bt.lc.Global) {
		a.warnf("%s", w)
		res.Warnings = append(res.Warnings, w)
	}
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
		return err
	}
	var host string
	if loc != nil {
		host = loc.host
	} else if box.Host == "auto" {
		candidates, _, cerr := scheduler.Candidates(box, bt.lc.Global.Hosts)
		if cerr != nil {
			return cerr
		}
		stats := make(map[string]protocol.HostStats, len(candidates))
		for _, cand := range candidates {
			crpc, gerr := p.get(ctx, cand)
			if gerr != nil {
				return gerr
			}
			var st protocol.HostStats
			if serr := crpc.Call(ctx, protocol.MethodHostStats, nil, &st); serr != nil {
				return serr
			}
			stats[cand] = st
		}
		placement, serr := scheduler.SelectAuto(box, bt.lc.Global.Hosts, stats)
		if serr != nil {
			return serr
		}
		host = placement.HostName
	} else {
		placement, err := bt.sel.Select(box)
		if err != nil {
			return err
		}
		host = placement.HostName
	}
	res.Host = host
	if err := config.ValidateAgainstHostPolicy(box, host, bt.lc.Global.Hosts[host]); err != nil {
		return err
	}
	rpc, err := p.get(ctx, host)
	if err != nil {
		return err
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
			w := "keeping the existing container; run kardus up --recreate to apply the new spec"
			a.warnf("%s", w)
			res.Warnings = append(res.Warnings, w)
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
			res.Warnings = append(res.Warnings, w)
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
		syncWarnings, err := a.syncOnUp(ctx, bt, rpc.Target())
		if err != nil {
			return err
		}
		res.Warnings = append(res.Warnings, syncWarnings...)
		if box.Sync.Mode == "git" {
			done := true
			if err := rpc.Call(ctx, protocol.MethodBoxStateUpdate, protocol.BoxStateUpdateParams{ID: bt.id(), InitialSyncDone: &done}, nil); err != nil {
				// The push already succeeded. An older host agent rejects this field, and
				// failing here would block every git-mode up until the agent is upgraded.
				w := fmt.Sprintf("cannot record the initial sync on %s (upgrade the host agent): %v", host, err)
				a.warnf("%s", w)
				res.Warnings = append(res.Warnings, w)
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
