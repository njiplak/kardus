package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

func newInspectCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect [box]",
		Short: "Show the manifest, live host state, drift, and snapshots of one box (read-only)",
		Long: `Show everything about one box in a single read-only call: where it runs, its
status, workdir, ports, services, network policy, spec drift against the manifests,
idle timeout, last activity, and snapshots.

A declared box that does not exist yet reports "exists": false. kardus inspect never
prompts, never installs a host agent, and never changes a box.`,
		Example: `  kardus inspect dev
  kardus inspect dev --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runInspect(cmd.Context(), firstArg(args))
		},
	}
}

type inspectNetwork struct {
	Mode          string   `json:"mode"`
	Allow         []string `json:"allow"`
	BlockMetadata bool     `json:"block_metadata"`
	BlockPrivate  bool     `json:"block_private"`
}

type inspectDrift struct {
	Detected      bool     `json:"detected"`
	ChangedFields []string `json:"changed_fields"`
}

// inspectResult is the --json output of kardus inspect.
type inspectResult struct {
	Box                   string                    `json:"box"`
	ID                    string                    `json:"id"`
	Scope                 string                    `json:"scope"`
	Project               string                    `json:"project,omitempty"`
	ProjectID             string                    `json:"project_id,omitempty"`
	Declared              bool                      `json:"declared"`
	Exists                bool                      `json:"exists"`
	Host                  string                    `json:"host,omitempty"`
	Status                string                    `json:"status"`
	CreatedAt             string                    `json:"created_at,omitempty"`
	Image                 string                    `json:"image,omitempty"`
	ImageDigest           string                    `json:"image_digest,omitempty"`
	Workdir               string                    `json:"workdir"`
	Shell                 string                    `json:"shell,omitempty"`
	Ports                 map[string]string         `json:"ports"`
	Services              []string                  `json:"services"`
	Network               inspectNetwork            `json:"network"`
	SyncMode              string                    `json:"sync_mode,omitempty"`
	EnvNames              []string                  `json:"env_names"`
	TrustApprovalRequired bool                      `json:"trust_approval_required"`
	Drift                 inspectDrift              `json:"drift"`
	IdleTimeout           string                    `json:"idle_timeout"`
	LastActivity          string                    `json:"last_activity,omitempty"`
	Snapshots             []protocol.SnapshotRecord `json:"snapshots"`
}

// runInspect combines manifest resolution, box.inspect, and box.snapshot.list.
func (a *app) runInspect(ctx context.Context, name string) error {
	bt, err := a.resolveExistingBox(name)
	if err != nil {
		return err
	}
	bt.sel.Prompt = nil
	p := a.newPool(bt.lc.Global.Hosts)
	p.readOnly = true
	defer p.close()

	var loc *located
	if bt.dynamic {
		loc, err = a.requireExisting(ctx, bt, p)
	} else {
		loc, err = a.findExisting(ctx, bt, p)
	}
	if err != nil {
		return err
	}

	box := bt.box
	res := inspectResult{
		Box: box.Identity.Box, ID: bt.id(), Scope: box.Identity.Scope, Project: box.Identity.Project,
		ProjectID: box.Identity.ProjectID, Declared: !bt.dynamic, Status: "not_created",
		Image: box.Image, Workdir: cmp.Or(box.Workdir, "/workspace"), Shell: box.Shell,
		Ports: map[string]string{}, Services: []string{}, SyncMode: box.Sync.Mode,
		EnvNames: []string{}, Drift: inspectDrift{ChangedFields: []string{}},
		IdleTimeout: "0", Snapshots: []protocol.SnapshotRecord{},
		Network: inspectNetwork{
			Mode: box.Network.Mode, Allow: nonNil(box.Network.Allow),
			BlockMetadata: box.Network.BlockMetadata, BlockPrivate: box.Network.BlockPrivate,
		},
	}
	if box.IdleTimeout > 0 {
		res.IdleTimeout = box.IdleTimeout.String()
	}
	for n := range box.Services {
		res.Services = append(res.Services, n)
	}
	slices.Sort(res.Services)
	if !bt.dynamic {
		for _, e := range box.Env {
			res.EnvNames = append(res.EnvNames, e.Key)
		}
		if res.TrustApprovalRequired, err = a.trustPending(box.Trust); err != nil {
			return err
		}
	}

	if loc != nil {
		rec := loc.rec
		res.Exists, res.Host, res.Status = true, loc.host, rec.Status
		res.CreatedAt, res.ImageDigest = rec.CreatedAt, rec.ImageDigest
		if rec.Ports != nil {
			res.Ports = rec.Ports
		}
		if rec.Services != nil {
			res.Services = rec.Services
		}
		if st := rec.State; st != nil {
			res.IdleTimeout, res.LastActivity = cmp.Or(st.IdleTimeout, "0"), st.LastActivity
			// The live network policy is the one the box was created with.
			var in spec.SpecHashInput
			if len(st.Spec) > 0 && json.Unmarshal(st.Spec, &in) == nil && in.Network.Mode != "" {
				res.Network = inspectNetwork{Mode: in.Network.Mode, Allow: nonNil(in.Network.Allow), BlockMetadata: in.Network.BlockMetadata, BlockPrivate: in.Network.BlockPrivate}
			}
			if bt.dynamic && len(st.CreateParams) > 0 {
				var cp protocol.BoxCreateParams
				if json.Unmarshal(st.CreateParams, &cp) == nil {
					res.Image = cp.Image
				}
			}
		}
		if !bt.dynamic && rec.SpecHash != box.SpecHash {
			var old []byte
			if rec.State != nil {
				old = rec.State.Spec
			}
			res.Drift = inspectDrift{Detected: true, ChangedFields: nonNil(changedFields(old, specInput(box)))}
		}
		var snaps protocol.BoxSnapshotListResult
		if err := loc.rpc.Call(ctx, protocol.MethodBoxSnapshotList, protocol.BoxIDParams{ID: bt.id()}, &snaps); err != nil {
			return err
		}
		if snaps.Snapshots != nil {
			res.Snapshots = snaps.Snapshots
		}
	}

	if a.flags.JSON {
		return a.printJSON(res)
	}
	tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(tw, "%s:\t%s\n", k, cmp.Or(v, "-")) }
	row("box", fmt.Sprintf("%s (%s)", res.Box, res.ID))
	row("scope", strings.TrimSpace(res.Scope+" "+res.Project))
	row("host", res.Host)
	row("status", res.Status)
	row("image", strings.TrimSpace(res.Image+" "+shortDigestOrEmpty(res.ImageDigest)))
	row("workdir", res.Workdir)
	row("ports", portList(res.Ports))
	row("services", strings.Join(res.Services, ", "))
	net := res.Network.Mode
	if len(res.Network.Allow) > 0 {
		net += " allow=" + strings.Join(res.Network.Allow, ",")
	}
	row("network", net)
	row("env", strings.Join(res.EnvNames, ", "))
	if res.Drift.Detected {
		row("drift", cmp.Or(strings.Join(res.Drift.ChangedFields, ", "), "unknown fields")+" (run kardus up --recreate)")
	}
	if res.TrustApprovalRequired {
		row("trust", "approval required (run kardus up in a terminal)")
	}
	row("idle_timeout", res.IdleTimeout)
	row("last_activity", res.LastActivity)
	names := make([]string, 0, len(res.Snapshots))
	for _, s := range res.Snapshots {
		names = append(names, s.Name)
	}
	row("snapshots", strings.Join(names, ", "))
	return tw.Flush()
}

func shortDigestOrEmpty(d string) string {
	if d == "" {
		return ""
	}
	return "(" + shortDigest(d) + ")"
}
