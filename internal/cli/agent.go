package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/agent"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/xdg"
)

// newHostDriver builds the host runtime driver. Tests replace it with a fake.
var newHostDriver = func() (runtime.Driver, agent.PodmanFacts, error) {
	p, err := runtime.NewPodman()
	if err != nil {
		return nil, nil, err
	}
	return p, p, nil
}

func newAgentStdioCmd(ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "stdio",
		Short: "Serve newline-delimited JSON-RPC 2.0 over stdin/stdout (proxies to Layer 2 daemon when active)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := xdg.Default()
			if err != nil {
				return err
			}
			// Layer 2: if the user-level daemon socket is active, proxy bytes directly
			// (docs/01-architecture.md section 5.2).
			if proxied, perr := agent.ProxyStdioToDaemon(cmd.Context(), agent.DaemonSocketPath(paths), ioStreams.In, ioStreams.Out); proxied {
				return perr
			}
			d, facts, err := newHostDriver()
			if err != nil {
				return err
			}
			h := &agent.Handler{
				Driver:    d,
				State:     &agent.StateStore{Paths: paths},
				HostInfo:  agent.HostFacts{Podman: facts, Driver: d}.Collect,
				HostStats: agent.StatsCollector{Driver: d}.Collect,
			}
			return agent.ServeStdio(cmd.Context(), ioStreams.In, ioStreams.Out, h)
		},
	}
}

func newAgentDaemonCmd(ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run the Layer 2 user-level systemd Unix socket daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			d, facts, err := newHostDriver()
			if err != nil {
				return err
			}
			paths, err := xdg.Default()
			if err != nil {
				return err
			}
			logger := slog.New(slog.NewTextHandler(ioStreams.Err, nil))
			state := &agent.StateStore{Paths: paths}
			prewarmer := &agent.Prewarmer{Paths: paths, Driver: d, Log: logger}
			reaper := &agent.IdleReaper{
				Driver:   d,
				State:    state,
				Sessions: &agent.SessionTracker{Paths: paths},
				Log:      logger,
			}
			h := &agent.Handler{
				Driver:    d,
				State:     state,
				HostInfo:  agent.HostFacts{Podman: facts, Driver: d}.Collect,
				HostStats: agent.StatsCollector{Driver: d}.Collect,
				Prewarmer: prewarmer,
				Daemon:    true,
			}

			go reaper.Run(cmd.Context())
			go prewarmer.Run(cmd.Context())
			return agent.ServeDaemon(cmd.Context(), agent.DaemonSocketPath(paths), h)
		},
	}
}

func newAgentExecCmd(ioStreams IO) *cobra.Command {
	var req string
	cmd := &cobra.Command{
		Use:   "exec",
		Short: "Execute a base64url-encoded box command directly without a remote shell",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			decoded, err := protocol.DecodeExecRequest(req)
			if err != nil {
				// The banner always comes first so the CLI can tell setup errors apart.
				_, _ = io.WriteString(ioStreams.Out, protocol.BannerLine+"\n")
				fmt.Fprintf(ioStreams.Err, "kardus agent: %v\n", err)
				return silentExit(spec.ExitRunSetup, err.Error())
			}
			d, _, err := newHostDriver()
			if err != nil {
				_, _ = io.WriteString(ioStreams.Out, protocol.BannerLine+"\n")
				fmt.Fprintf(ioStreams.Err, "kardus agent: %v\n", err)
				return silentExit(spec.ExitRunSetup, err.Error())
			}
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			if f, ok := ioStreams.Out.(*os.File); ok {
				go agent.WatchHangup(ctx, f, cancel)
			}
			code := agent.Exec(ctx, d, decoded, ioStreams.In, ioStreams.Out, ioStreams.Err)
			return silentExit(code, fmt.Sprintf("command exited with code %d", code))
		},
	}
	cmd.Flags().StringVar(&req, "req", "", "base64url JSON exec request")
	_ = cmd.MarkFlagRequired("req")
	return cmd
}

// newAgentFirewallCmd is re-executed by the host agent under "podman unshare" to install
// namespace firewall rules between podman init and podman start (docs/02 section 5).
func newAgentFirewallCmd() *cobra.Command {
	var netns, specArg string
	var check bool
	cmd := &cobra.Command{
		Use:    "firewall",
		Short:  "Install or check namespace firewall rules (internal)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if netns == "" {
				return spec.UsageError("--netns is required", nil)
			}
			if check {
				ok, err := runtime.FirewallInstalled(netns)
				if err != nil {
					return err
				}
				if !ok {
					return silentExit(1, "firewall table missing")
				}
				return nil
			}
			fs, err := runtime.DecodeFirewallSpec(specArg)
			if err != nil {
				return err
			}
			if err := runtime.InstallFirewall(netns, fs); err != nil {
				return spec.PrerequisiteError("install namespace firewall", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&netns, "netns", "", "Network namespace path")
	cmd.Flags().StringVar(&specArg, "spec", "", "base64url JSON firewall spec")
	cmd.Flags().BoolVar(&check, "check", false, "Only check whether the Kardus table exists")
	return cmd
}

func newAgentProxyCmd() *cobra.Command {
	var listen, specArg string
	cmd := &cobra.Command{
		Use:    "proxy",
		Short:  "Run the per-box restricted-mode egress allowlist proxy (internal)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if listen == "" {
				listen = runtime.ProxyListenAddr
			}
			ps, err := runtime.DecodeProxySpec(specArg)
			if err != nil {
				return err
			}
			return agent.RunProxy(cmd.Context(), listen, ps)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", runtime.ProxyListenAddr, "Listen address (host:port)")
	cmd.Flags().StringVar(&specArg, "spec", "", "base64url JSON proxy spec")
	_ = cmd.MarkFlagRequired("spec")
	return cmd
}

func newAgentExecStopCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:    "exec-stop",
		Short:  "Stop the box processes of one interrupted kardus run command (runs under podman unshare)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if token == "" {
				return spec.UsageError("--token is required", nil)
			}
			agent.StopTagged("/proc", token, 5*time.Second)
			return nil
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "Value of "+runtime.ExecTokenEnv+" to stop")
	return cmd
}

func newAgentSSHRelayCmd(ioStreams IO) *cobra.Command {
	var sock string
	cmd := &cobra.Command{
		Use:    "ssh-relay",
		Short:  "Bridge forwarded SSH agent requests inside a box over stdio (internal)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if sock == "" {
				return spec.UsageError("--socket is required", nil)
			}
			return agent.RunSSHRelayContainer(cmd.Context(), sock, ioStreams.In, ioStreams.Out)
		},
	}
	cmd.Flags().StringVar(&sock, "socket", "", "Unix socket path inside /run/kardus")
	_ = cmd.MarkFlagRequired("socket")
	return cmd
}
