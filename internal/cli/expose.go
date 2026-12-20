package cli

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/preview"
	"ilzam.dev/kardus/internal/spec"
)

func newExposeCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var localPort int
	cmd := &cobra.Command{
		Use:   "expose [box] <port>",
		Short: "Open an encrypted local SSH tunnel (127.0.0.1) to a box port",
		Example: `  kardus expose dev 3000             # blocks until Ctrl-C
  kardus run dev -- curl -fsS localhost:3000/health   # check a service without a tunnel`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			var boxName, portStr string
			if len(args) == 1 {
				portStr = args[0]
			} else {
				boxName, portStr = args[0], args[1]
			}
			boxPort, err := strconv.Atoi(portStr)
			if err != nil {
				return spec.UsageError(fmt.Sprintf("invalid port %q", portStr), err)
			}
			if err := spec.ValidatePort(boxPort); err != nil {
				return err
			}
			if localPort == 0 {
				localPort = boxPort
			}
			if err := spec.ValidatePort(localPort); err != nil {
				return err
			}
			return a.runExpose(cmd.Context(), boxName, boxPort, localPort)
		},
	}
	cmd.Flags().IntVar(&localPort, "local-port", 0, "Local 127.0.0.1 port to listen on (defaults to <port>)")
	return cmd
}

func (a *app) runExpose(ctx context.Context, boxName string, boxPort, localPort int) error {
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
	if loc.rec.Status != "running" {
		return boxNotRunning(bt, loc)
	}
	mapped, ok := loc.rec.Ports[strconv.Itoa(boxPort)]
	if !ok || mapped == "" {
		return spec.UsageError(
			fmt.Sprintf("port %d is not published on box %s; add %d to boxes.%s.ports in kardus.yml and run kardus up --recreate",
				boxPort, bt.box.Identity.Box, boxPort, bt.box.Identity.Box),
			nil,
		)
	}
	hostIP, hostPortStr, err := net.SplitHostPort(mapped)
	if err != nil {
		return spec.PrerequisiteError(fmt.Sprintf("invalid host port mapping %q for port %d", mapped, boxPort), err)
	}
	hostPort, err := strconv.Atoi(hostPortStr)
	if err != nil {
		return spec.PrerequisiteError(fmt.Sprintf("invalid host port %q for port %d", hostPortStr, boxPort), err)
	}
	if hostIP == "" {
		hostIP = "127.0.0.1"
	}

	// ssh would fail on a busy port only after the endpoint was printed, and without the
	// cause. ssh still checks the bind itself (ExitOnForwardFailure) for a later race.
	if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))); err != nil {
		return spec.UsageError(fmt.Sprintf("local port 127.0.0.1:%d is not available: %v", localPort, err), nil).
			WithReason(spec.ReasonPortInUse, "pass --local-port with a free port")
	} else {
		_ = ln.Close()
	}

	target := loc.rpc.Target()
	p.close()

	ep := preview.Endpoint{
		URL:        fmt.Sprintf("http://127.0.0.1:%d", localPort),
		LocalPort:  localPort,
		RemoteHost: hostIP,
		RemotePort: hostPort,
		BoxPort:    boxPort,
	}
	if a.flags.JSON {
		if err := a.printJSON(map[string]any{
			"box":      bt.box.Identity.Box,
			"host":     loc.host,
			"endpoint": ep,
		}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(a.io.Out, "Exposing %s:%d at %s (via %s %s:%d). Press Ctrl-c to stop.\n",
			bt.box.Identity.Box, boxPort, ep.URL, loc.host, hostIP, hostPort)
	}

	prov := preview.SSHTunnel{Transport: a.tr}
	return prov.Expose(ctx, target, ep)
}
