package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

func newCloneCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var snapName string
	cmd := &cobra.Command{
		Use:   "clone <box> <new-box>",
		Short: "Create a new box from an existing box or snapshot (zero secrets)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runClone(cmd.Context(), args[0], args[1], snapName)
		},
	}
	cmd.Flags().StringVar(&snapName, "snapshot", "", "Clone from a named snapshot instead of the current box state")
	return cmd
}

func (a *app) runClone(ctx context.Context, sourceBox, targetBox, snapName string) error {
	if err := spec.ValidateName("box", targetBox); err != nil {
		return err
	}
	if snapName != "" {
		if err := spec.ValidateName("snapshot", snapName); err != nil {
			return err
		}
	}
	bt, err := a.resolveExistingBox(sourceBox)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}

	if snapName != "" {
		a.infof("Cloning box %s (snapshot %s) -> %s on %s...", bt.box.Identity.Box, snapName, targetBox, loc.host)
	} else {
		a.infof("Cloning box %s -> %s on %s...", bt.box.Identity.Box, targetBox, loc.host)
	}
	var res protocol.BoxCloneResult
	if err := loc.rpc.Call(ctx, protocol.MethodBoxClone, protocol.BoxCloneParams{
		Source:    bt.id(),
		Snapshot:  snapName,
		TargetBox: targetBox,
	}, &res); err != nil {
		return err
	}

	targetCopy := &config.ResolvedBox{
		Identity: spec.Identity{
			Scope:     bt.box.Identity.Scope,
			Owner:     bt.box.Identity.Owner,
			Project:   bt.box.Identity.Project,
			ProjectID: bt.box.Identity.ProjectID,
			Box:       targetBox,
		},
	}
	if err := bt.sel.Remember(targetCopy, loc.host); err != nil {
		a.warnf("cannot update placement cache: %v", err)
	}

	if a.flags.JSON {
		return a.printJSON(map[string]any{
			"source":   bt.box.Identity.Box,
			"snapshot": snapName,
			"box":      targetBox,
			"id":       res.ID,
			"host":     loc.host,
			"status":   res.Status,
			"ports":    res.Ports,
		})
	}
	fmt.Fprintf(a.io.Out, "Cloned box %s -> %s (%s) on %s: %s\n", bt.box.Identity.Box, targetBox, res.ID, loc.host, res.Status)
	return nil
}
