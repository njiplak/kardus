package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

// ttyCheck reports whether a reader is an interactive terminal (tests replace it).
var ttyCheck = func(r any) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func newShCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var forwardAgent bool
	cmd := &cobra.Command{
		Use:   "sh [box]",
		Short: "Attach an interactive terminal session to a box",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runSh(cmd.Context(), firstArg(args), forwardAgent)
		},
	}
	cmd.Flags().BoolVar(&forwardAgent, "forward-agent", false, "Forward the workstation SSH agent into the session (needs policy.allow_forward_agent)")
	return cmd
}

// runSh rewrites tmpfs secrets, then attaches to tmux (or the shell) in the box
// (docs/04-cli-and-host-protocol.md section 1.1).
func (a *app) runSh(ctx context.Context, name string, forwardAgent bool) error {
	if a.flags.JSON {
		return spec.UsageError("kardus sh is interactive and does not support --json; use kardus run", nil).
			WithReason(spec.ReasonInteractiveNeeded, "use: kardus run <box> -- <cmd>")
	}
	if !ttyCheck(a.io.In) {
		return spec.UsageError("kardus sh needs an interactive terminal; use kardus run for scripts", nil).
			WithReason(spec.ReasonInteractiveNeeded, "use: kardus run <box> -- <cmd>")
	}
	bt, err := a.resolveExistingBox(name)
	if err != nil {
		return err
	}
	if err := a.ensureTrust(bt.box.Trust); err != nil {
		return err
	}
	envLines, err := a.collectEnv(bt)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	if forwardAgent {
		if !bt.lc.Global.Hosts[loc.host].Policy.AllowForwardAgent {
			return spec.PolicyError(fmt.Sprintf("host %q has policy.allow_forward_agent=false", loc.host), nil).
				WithReason(spec.ReasonPolicyDenied, fmt.Sprintf("ask the user to set hosts.%s.policy.allow_forward_agent: true in the global kardus.yml", loc.host))
		}
		fmt.Fprintln(a.io.Err, "WARNING: WHILE --forward-agent IS ACTIVE, ANY PROCESS OR AI AGENT INSIDE THE BOX CAN REQUEST SIGNATURES FROM YOUR LOCAL SSH AGENT.")
	}
	if loc.rec.Status != "running" {
		return boxNotRunning(bt, loc)
	}
	if err := loc.rpc.Call(ctx, protocol.MethodBoxEnvWrite, protocol.BoxEnvWriteParams{ID: bt.id(), Env: envLines}, nil); err != nil {
		return err
	}

	enc, err := protocol.EncodeExecRequest(protocol.ExecRequest{
		Kind: protocol.ExecKindShell, BoxID: bt.id(), TTY: true,
		Shell: bt.box.Shell, Workdir: bt.box.Workdir, LoadSecrets: true, ForwardAgent: forwardAgent,
	})
	if err != nil {
		return err
	}
	args, err := hostclient.AgentArgs(version.Version, "agent", "exec", "--req", enc)
	if err != nil {
		return err
	}
	strip := &protocol.BannerStripWriter{W: a.io.Out}
	code, err := a.tr.RunTTY(ctx, loc.rpc.Target(), args, transport.TTYOptions{
		ForwardAgent: forwardAgent, Stdin: a.io.In, Stdout: strip, Stderr: a.io.Err,
	})
	if err != nil {
		return err
	}
	if !strip.SawBanner() && code != 0 {
		return spec.TransportError(fmt.Sprintf("session to %s ended before the host agent started (exit %d)", loc.host, code), nil)
	}
	return silentExit(code, fmt.Sprintf("shell exited with code %d", code))
}
