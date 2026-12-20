package cli

import (
	"context"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

func newSnapCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snap",
		Short: "Create, list, and roll back zero-secret box snapshots (Layer 2)",
	}
	cmd.AddCommand(
		newSnapCreateCmd(flags, ioStreams),
		newSnapLsCmd(flags, ioStreams),
		newSnapRollbackCmd(flags, ioStreams),
	)
	return cmd
}

func newSnapCreateCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "create <box> <snap>",
		Short: "Save the current filesystem and workspace state of a box as a named snapshot (zero secrets)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runSnapCreate(cmd.Context(), args[0], args[1], force)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "Replace an existing snapshot with the same name")
	return cmd
}

func newSnapLsCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "ls <box>",
		Short: "List all snapshots stored for a box on its host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runSnapLs(cmd.Context(), args[0])
		},
	}
}

func newSnapRollbackCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "rollback <box> <snap>",
		Short: "Restore a box filesystem and /workspace to an earlier saved snapshot",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runSnapRollback(cmd.Context(), args[0], args[1])
		},
	}
}

func (a *app) runSnapCreate(ctx context.Context, boxName, snapName string, force bool) error {
	if err := spec.ValidateName("snapshot", snapName); err != nil {
		return err
	}
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	a.infof("Creating snapshot %s of box %s on %s...", snapName, bt.box.Identity.Box, loc.host)
	var rec protocol.SnapshotRecord
	if err := loc.rpc.Call(ctx, protocol.MethodBoxSnapshot, protocol.BoxSnapshotParams{ID: bt.id(), Name: snapName, Force: force}, &rec); err != nil {
		return err
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{"box": bt.box.Identity.Box, "host": loc.host, "snapshot": rec})
	}
	fmt.Fprintf(a.io.Out, "Saved snapshot %s of box %s on %s (%s, %s)\n", rec.Name, bt.box.Identity.Box, loc.host, rec.Driver, rec.SnapshotID)
	return nil
}

func (a *app) runSnapLs(ctx context.Context, boxName string) error {
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	var out protocol.BoxSnapshotListResult
	if err := loc.rpc.Call(ctx, protocol.MethodBoxSnapshotList, protocol.BoxIDParams{ID: bt.id()}, &out); err != nil {
		return err
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{"box": bt.box.Identity.Box, "host": loc.host, "snapshots": out.Snapshots})
	}
	tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SNAPSHOT\tDRIVER\tCREATED\tID")
	for _, s := range out.Snapshots {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Name, s.Driver, s.CreatedAt, s.SnapshotID)
	}
	return tw.Flush()
}

func (a *app) runSnapRollback(ctx context.Context, boxName, snapName string) error {
	if err := spec.ValidateName("snapshot", snapName); err != nil {
		return err
	}
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	a.infof("Rolling back box %s on %s to snapshot %s (stopping box, restoring /workspace, restarting)...", bt.box.Identity.Box, loc.host, snapName)
	var res protocol.StatusResult
	if err := loc.rpc.Call(ctx, protocol.MethodBoxRollback, protocol.BoxRollbackParams{ID: bt.id(), Name: snapName}, &res); err != nil {
		return err
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{"box": bt.box.Identity.Box, "host": loc.host, "snapshot": snapName, "status": res.Status, "ports": res.Ports})
	}
	fmt.Fprintf(a.io.Out, "Rolled back box %s on %s to snapshot %s: %s\n", bt.box.Identity.Box, loc.host, snapName, res.Status)
	return nil
}
