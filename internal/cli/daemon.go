package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/bootstrap"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

func newHostDaemonCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Install or upgrade the Layer 2 non-root systemd --user host daemon",
	}
	cmd.AddCommand(newHostDaemonInstallCmd(flags, ioStreams))
	return cmd
}

func newHostDaemonInstallCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "install <name>",
		Short: "Install or upgrade the Layer 2 systemd --user daemon after confirming idle_timeout boxes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runHostDaemonInstall(cmd.Context(), args[0], yes)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm installation without interactive prompt")
	return cmd
}

type daemonInstallResult struct {
	Host          string   `json:"host"`
	AgentVersion  string   `json:"agent_version"`
	IdleBoxes     []string `json:"idle_timeout_boxes,omitempty"`
	PrewarmImages []string `json:"prewarm_images,omitempty"`
}

// runHostDaemonInstall implements docs/04-cli-and-host-protocol.md section 1.2 and
// docs/01-architecture.md section 8.2.
func (a *app) runHostDaemonInstall(ctx context.Context, hostName string, yes bool) error {
	if err := spec.ValidateName("host", hostName); err != nil {
		return err
	}
	global, err := a.loadGlobal()
	if err != nil {
		return err
	}
	hc, ok := global.Hosts[hostName]
	if !ok {
		return spec.UsageError(fmt.Sprintf("unknown host %q", hostName), nil)
	}

	rpc, err := a.connect(ctx, hc.SSH, agentOptions{})
	if err != nil {
		return err
	}
	var info protocol.HostInfo
	err = rpc.Call(ctx, protocol.MethodHostInfo, nil, &info)
	if err != nil {
		_ = rpc.Close()
		return err
	}
	if !info.Systemd {
		_ = rpc.Close()
		return spec.PrerequisiteError(fmt.Sprintf("host %q does not run systemd; the Layer 2 user daemon requires systemd --user", hostName), nil)
	}
	if !info.Linger {
		_ = rpc.Close()
		return spec.PrerequisiteError(fmt.Sprintf("systemd linger is off on %q; run: sudo loginctl enable-linger %s", hostName, info.User), nil)
	}

	wasDaemon := rpc.Hello.Daemon
	var idleBoxes []string
	if global.Owner != "" {
		var list protocol.BoxListResult
		if err := rpc.Call(ctx, protocol.MethodBoxList, protocol.BoxListParams{Owner: global.Owner}, &list); err == nil {
			for _, b := range list.Boxes {
				if b.State != nil && hasPositiveIdleTimeout(b.State.IdleTimeout) {
					idleBoxes = append(idleBoxes, fmt.Sprintf("%s (%s, idle_timeout=%s)", b.Box, b.ID, b.State.IdleTimeout))
				}
			}
		}
	}
	_ = rpc.Close()

	if len(idleBoxes) > 0 && !yes {
		if !a.interactive() {
			return spec.PolicyError(fmt.Sprintf("host %q has boxes with idle_timeout > 0 (%s); pass --yes to confirm daemon install", hostName, strings.Join(idleBoxes, ", ")), nil)
		}
		fmt.Fprintf(a.io.Err, "The following boxes on %s have idle_timeout > 0 and will be reaped when idle:\n", hostName)
		for _, desc := range idleBoxes {
			fmt.Fprintf(a.io.Err, "  - %s\n", desc)
		}
		ok, err := a.confirm("Install or upgrade the Layer 2 host daemon on " + hostName + "?")
		if err != nil {
			return err
		}
		if !ok {
			return spec.PolicyError("daemon installation declined", nil)
		}
	}

	// The global templates of this workstation become the whole pre-warm list, so an image
	// whose template was removed stops being pulled, and no templates stops pre-warming.
	prewarm := []string{}
	for _, t := range global.Templates {
		if t.Image != nil && *t.Image != "" {
			prewarm = append(prewarm, *t.Image)
		}
	}
	slices.Sort(prewarm)
	prewarm = slices.Compact(prewarm)

	// Replace prewarm.json before restarting an existing daemon so its startup pull never
	// fetches an image whose template was just removed. Older daemons without "replace"
	// fail here harmlessly and get updated by the post-restart call below.
	if wasDaemon {
		if prpc, perr := a.connect(ctx, hc.SSH, agentOptions{}); perr == nil {
			_ = prpc.Call(ctx, protocol.MethodHostPrewarm, protocol.HostPrewarmParams{Images: prewarm, Replace: true}, nil)
			_ = prpc.Close()
		}
	}

	home, _, err := bootstrap.HomeAndArch(ctx, a.tr, hc.SSH)
	if err != nil {
		return err
	}
	bestVer, err := bootstrap.HighestAgentVersion(ctx, a.tr, hc.SSH, home, version.Version)
	if err != nil {
		return err
	}
	if err := bootstrap.InstallDaemonUnit(ctx, a.tr, hc.SSH, home, bestVer); err != nil {
		return err
	}

	var pRes protocol.HostPrewarmResult
	drpc, err := a.connect(ctx, hc.SSH, agentOptions{})
	if err == nil {
		err = drpc.Call(ctx, protocol.MethodHostPrewarm, protocol.HostPrewarmParams{Images: prewarm, Replace: true}, &pRes)
		_ = drpc.Close()
	}
	if err != nil {
		a.warnf("the daemon is installed, but the template pre-warm list was not updated: %v", err)
	}
	prewarm = pRes.Queued

	res := daemonInstallResult{
		Host:          hostName,
		AgentVersion:  bestVer,
		IdleBoxes:     idleBoxes,
		PrewarmImages: prewarm,
	}
	if a.flags.JSON {
		return a.printJSON(res)
	}
	fmt.Fprintf(a.io.Out, "Installed Layer 2 daemon on %s (agent %s; running boxes untouched)\n", hostName, bestVer)
	if len(idleBoxes) > 0 {
		fmt.Fprintf(a.io.Out, "  idle reaper active for: %s\n", strings.Join(idleBoxes, ", "))
	}
	if len(prewarm) > 0 {
		fmt.Fprintf(a.io.Out, "  template pre-warming queued for %d image(s)\n", len(prewarm))
	}
	return nil
}

func hasPositiveIdleTimeout(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return false
	}
	d, err := time.ParseDuration(s)
	return err == nil && d > 0
}
