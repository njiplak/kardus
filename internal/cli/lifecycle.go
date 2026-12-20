package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

func newLsCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List boxes across configured hosts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runLs(cmd.Context(), all)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "List every global and project box owned by the current owner")
	return cmd
}

type lsRow struct {
	protocol.BoxRecord
	Host string `json:"host"`
}

type lsResult struct {
	Boxes            []lsRow           `json:"boxes"`
	UnreachableHosts map[string]string `json:"unreachable_hosts,omitempty"`
}

// runLs queries every configured host (docs/04-cli-and-host-protocol.md section 1.1).
// Without --all it shows the current project's boxes, or global boxes outside a project.
func (a *app) runLs(ctx context.Context, all bool) error {
	var global *config.GlobalManifest
	inProject, projectID := false, ""
	if all {
		// --all needs no project, so a broken ./kardus.yml must not block it.
		g, err := a.loadGlobal()
		if err != nil {
			return err
		}
		global = g
	} else {
		lc, err := a.loadConfig()
		if err != nil {
			return err
		}
		global, inProject = lc.Global, lc.Project != nil
		if inProject {
			projectID = lc.ProjectID
		}
	}
	if global.Owner == "" {
		return spec.UsageError("global owner is unset; run kardus init or kardus host add first", nil)
	}

	hosts := make([]string, 0, len(global.Hosts))
	for h := range global.Hosts {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	var mu sync.Mutex
	var wg sync.WaitGroup
	res := lsResult{Boxes: []lsRow{}, UnreachableHosts: map[string]string{}}
	for _, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rpc, err := a.connect(ctx, global.Hosts[h].SSH, agentOptions{})
			var out protocol.BoxListResult
			if err == nil {
				err = rpc.Call(ctx, protocol.MethodBoxList, protocol.BoxListParams{Owner: global.Owner, ProjectID: projectID}, &out)
				_ = rpc.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.UnreachableHosts[h] = err.Error()
				return
			}
			for _, b := range out.Boxes {
				if !all && !inProject && b.Scope != spec.ScopeGlobal {
					continue
				}
				res.Boxes = append(res.Boxes, lsRow{BoxRecord: b, Host: h})
			}
		}()
	}
	wg.Wait()
	slices.SortFunc(res.Boxes, func(x, y lsRow) int {
		return strings.Compare(x.Host+"\x00"+x.Box+"\x00"+x.ID, y.Host+"\x00"+y.Box+"\x00"+y.ID)
	})

	if a.flags.JSON {
		return a.printJSON(res)
	}
	tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
	header := "BOX\tSCOPE\tPROJECT\tHOST\tSTATUS\tPORTS\tDIGEST"
	if all {
		// Project names can repeat across repositories; the project_id tells them apart.
		header += "\tPROJECT_ID"
	}
	fmt.Fprintln(tw, header)
	for _, b := range res.Boxes {
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s", b.Box, b.Scope, cmp.Or(b.Project, "-"), b.Host, b.Status, portList(b.Ports), shortDigest(b.ImageDigest))
		if all {
			row += "\t" + cmp.Or(b.ProjectID, "-")
		}
		fmt.Fprintln(tw, row)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, h := range hosts {
		if msg, ok := res.UnreachableHosts[h]; ok {
			a.warnf("host %s did not answer: %s", h, msg)
		}
	}
	return nil
}

func portList(ports map[string]string) string {
	if len(ports) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(ports))
	for k := range ports {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"->"+ports[k])
	}
	return strings.Join(parts, ",")
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	if d == "" {
		return "-"
	}
	return d
}

func newStopCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "stop [box]",
		Short: "Stop a running box while keeping /workspace",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runLifecycle(cmd.Context(), firstArg(args), protocol.MethodBoxStop, false)
		},
	}
}

func newRmCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var volumes bool
	cmd := &cobra.Command{
		Use:   "rm [box]",
		Short: "Remove a box, its network, and sidecars",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runLifecycle(cmd.Context(), firstArg(args), protocol.MethodBoxRemove, volumes)
		},
	}
	cmd.Flags().BoolVar(&volumes, "volumes", false, "Also remove the /workspace volume")
	return cmd
}

// leftoverHost picks the host where a declared box was last placed, so kardus rm can
// remove a network, volume, and state file left behind without a container. It returns
// notFound when no placement is known.
func (a *app) leftoverHost(ctx context.Context, bt *boxTarget, p *pool, notFound error) (*located, error) {
	host := bt.sel.Cache.Entries[bt.box.Identity.Hash()]
	if host == "" && bt.box.Host != "auto" {
		host = bt.box.Host
	}
	if _, ok := bt.lc.Global.Hosts[host]; !ok || spec.ExitCode(notFound) != spec.ExitUsageConfig {
		return nil, notFound
	}
	rpc, err := p.get(ctx, host)
	if err != nil {
		return nil, err
	}
	return &located{host: host, rpc: rpc}, nil
}

func (a *app) runLifecycle(ctx context.Context, name, method string, volumes bool) error {
	bt, err := a.resolveExistingBox(name)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil && method == protocol.MethodBoxRemove && !bt.dynamic {
		loc, err = a.leftoverHost(ctx, bt, p, err)
	}
	if err != nil {
		return err
	}
	var res protocol.StatusResult
	switch method {
	case protocol.MethodBoxStop:
		err = loc.rpc.Call(ctx, method, protocol.BoxStopParams{ID: bt.id(), TimeoutSec: 10}, &res)
	case protocol.MethodBoxRemove:
		err = loc.rpc.Call(ctx, method, protocol.BoxRemoveParams{ID: bt.id(), RemoveVolume: volumes}, &res)
		if err == nil {
			delete(bt.sel.Cache.Entries, bt.box.Identity.Hash())
			if serr := bt.sel.Cache.Save(); serr != nil {
				a.warnf("cannot update placement cache: %v", serr)
			}
		}
	}
	if err != nil {
		return err
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{"box": bt.box.Identity.Box, "id": bt.id(), "host": loc.host, "status": res.Status, "volume_removed": volumes && method == protocol.MethodBoxRemove})
	}
	fmt.Fprintf(a.io.Out, "Box %s (%s) on %s: %s\n", bt.box.Identity.Box, bt.id(), loc.host, res.Status)
	return nil
}
