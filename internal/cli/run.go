package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

func newRunCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "run [box] -- <cmd...>",
		Short: "Run a single command inside a box",
		Args: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash < 0 || dash > 1 || dash == len(args) {
				return setupFailure(spec.UsageError("usage: kardus run [box] -- <cmd...>", nil))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			box := ""
			if dash == 1 {
				box = args[0]
			}
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return setupFailure(err)
			}
			return a.runRun(cmd.Context(), box, args[dash:])
		},
	}
}

// setupFailure maps any error before the remote command starts to exit code 125 while
// keeping its category (docs/04-cli-and-host-protocol.md section 6.1).
func setupFailure(err error) error {
	if err == nil {
		return nil
	}
	var se *spec.Error
	if errors.As(err, &se) {
		return &spec.Error{Code: spec.ExitRunSetup, Category: se.Category, Message: se.Message, Err: se.Err}
	}
	return &spec.Error{Code: spec.ExitRunSetup, Category: "general", Message: err.Error()}
}

// runRun returns the exact remote exit code, 125 for setup failures, and 255 when the
// connection drops mid-run.
func (a *app) runRun(ctx context.Context, name string, command []string) error {
	bt, err := a.resolveExistingBox(name)
	if err != nil {
		return setupFailure(err)
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return setupFailure(err)
	}
	if loc.rec.Status != "running" {
		return setupFailure(spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up %s first", bt.box.Identity.Box, loc.rec.Status, bt.box.Identity.Box), nil))
	}
	target := loc.rpc.Target()
	p.close()

	r, err := a.agentExec(ctx, target, protocol.ExecRequest{
		Kind: protocol.ExecKindRun, BoxID: bt.id(), Workdir: bt.box.Workdir,
		Command: command, LoadSecrets: true,
	}, a.io.In, a.io.Out, a.io.Err)
	if err != nil {
		if ctx.Err() != nil {
			return silentExit(130, "interrupted")
		}
		return setupFailure(err)
	}
	if ctx.Err() != nil {
		return silentExit(130, "interrupted")
	}
	if r.Code == spec.ExitRunDisconnect || r.Code < 0 {
		fmt.Fprintf(a.io.Err, "kardus: remote result unknown: connection to %s dropped while box %s ran the command\n", loc.host, bt.box.Identity.Box)
		return silentExit(spec.ExitRunDisconnect, "remote result unknown")
	}
	return silentExit(r.Code, fmt.Sprintf("remote command exited with code %d", r.Code))
}
