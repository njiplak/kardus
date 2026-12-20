package cli

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/bootstrap"
	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/scheduler"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

var tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,62}$`)

func newHostAddCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var o hostAddOptions
	cmd := &cobra.Command{
		Use:   "add <name> <ssh>",
		Short: "Probe a Linux host over SSH, push the host agent, and register it",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runHostAdd(cmd.Context(), args[0], args[1], o)
		},
	}
	cmd.Flags().StringSliceVar(&o.tags, "tags", nil, "Capability tags matched by box need selectors (comma-separated)")
	cmd.Flags().BoolVar(&o.bootstrap, "bootstrap", false, "Run the printed host setup commands once with sudo")
	cmd.Flags().StringVar(&o.owner, "owner", "", "Owner name to write to global config if unset")
	cmd.Flags().StringVar(&o.agentBinary, "agent-binary", "", "Local linux host agent binary to upload (unsigned only on development builds)")
	return cmd
}

type hostAddOptions struct {
	tags        []string
	bootstrap   bool
	owner       string
	agentBinary string
}

type hostAddResult struct {
	Host          string   `json:"host"`
	SSH           string   `json:"ssh"`
	Arch          string   `json:"arch"`
	OS            string   `json:"os"`
	PodmanVersion string   `json:"podman_version"`
	Tags          []string `json:"tags"`
	AgentVersion  string   `json:"agent_version"`
}

// runHostAdd follows docs/04-cli-and-host-protocol.md section 2.1.
func (a *app) runHostAdd(ctx context.Context, name, sshTarget string, o hostAddOptions) error {
	if err := spec.ValidateName("host", name); err != nil {
		return err
	}
	target, err := transport.ParseTarget(sshTarget)
	if err != nil {
		return err
	}
	tags := []string{}
	for _, t := range o.tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if !tagPattern.MatchString(t) {
			return spec.UsageError(fmt.Sprintf("invalid tag %q: must match %s", t, tagPattern), nil)
		}
		tags = append(tags, t)
	}
	if target.IsRoot() {
		a.warnf("connecting as root gives box workloads a path to host root; create a personal non-root SSH user (docs/02 section 2.1)")
	}

	global, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if _, exists := global.Hosts[name]; exists {
		return spec.UsageError(fmt.Sprintf("host %q is already registered; run kardus host rm %s first", name, name), nil)
	}
	if err := a.ensureOwner(global, o.owner); err != nil {
		return err
	}

	a.infof("Probing %s (read-only)...", sshTarget)
	probe, err := bootstrap.RunProbe(ctx, a.tr, sshTarget)
	if err != nil {
		return err
	}
	if problems := bootstrap.Assess(probe); len(problems) > 0 {
		if probe, err = a.fixHost(ctx, sshTarget, probe, problems, o.bootstrap); err != nil {
			return err
		}
	}

	if err := a.installAgent(ctx, sshTarget, agentOptions{LocalBinary: o.agentBinary}); err != nil {
		return err
	}
	rpc, err := hostclient.Dial(ctx, a.tr, sshTarget, version.Version)
	if err != nil {
		return err
	}
	var info protocol.HostInfo
	err = rpc.Call(ctx, protocol.MethodHostInfo, nil, &info)
	_ = rpc.Close()
	if err != nil {
		return err
	}

	tags = append(tags, "arch:"+probe.Arch)
	slices.Sort(tags)
	tags = slices.Compact(tags)
	if err := config.SetGlobalHost(a.globalPath(), name, config.HostConfig{SSH: sshTarget, Tags: tags, Runtime: "podman"}); err != nil {
		return err
	}

	res := hostAddResult{
		Host: name, SSH: sshTarget, Arch: probe.Arch, OS: strings.TrimSpace(probe.OS.ID + " " + probe.OS.VersionID),
		PodmanVersion: info.PodmanVersion, Tags: tags, AgentVersion: version.Version,
	}
	if a.flags.JSON {
		return a.printJSON(res)
	}
	fmt.Fprintf(a.io.Out, "Registered host %s (%s, %s, Podman %s, tags %s)\n", name, res.OS, res.Arch, res.PodmanVersion, strings.Join(tags, ","))
	fmt.Fprintf(a.io.Out, "Run kardus host check %s to verify every security and runtime check.\n", name)
	return nil
}

// fixHost prints the exact setup commands and, with --bootstrap, runs them once with
// sudo over a TTY, then probes again (docs/02-security-and-os-portability.md section 2.2).
func (a *app) fixHost(ctx context.Context, sshTarget string, probe bootstrap.Probe, problems []bootstrap.Problem, run bool) (bootstrap.Probe, error) {
	cmds, note := bootstrap.Plan(probe)
	if a.flags.JSON && !run {
		// Keep stderr to the single JSON error object: the error carries the details.
		var msgs, lines []string
		for _, p := range problems {
			msgs = append(msgs, p.Message)
		}
		for _, c := range cmds {
			lines = append(lines, strings.Join(c, " "))
		}
		return probe, spec.PrerequisiteError(fmt.Sprintf("host %s is not ready: %s", sshTarget, strings.Join(msgs, "; ")), nil).
			WithReason(spec.ReasonHostNotReady, "ask the user to run these commands on the host, or kardus host add --bootstrap: "+strings.Join(lines, "; "))
	}
	fmt.Fprintf(a.io.Err, "Host %s is missing prerequisites:\n", sshTarget)
	fixable := true
	for _, p := range problems {
		fmt.Fprintf(a.io.Err, "  - %s\n", p.Message)
		fixable = fixable && p.Fixable
	}
	if note != "" {
		fmt.Fprintf(a.io.Err, "Note: %s\n", note)
	}
	if len(cmds) > 0 {
		fmt.Fprintln(a.io.Err, "Host setup commands:")
		for _, c := range cmds {
			fmt.Fprintf(a.io.Err, "  %s\n", strings.Join(c, " "))
		}
	}
	if !run {
		return probe, spec.PrerequisiteError(fmt.Sprintf("host %s is not ready; run the commands above on the host, or pass --bootstrap", sshTarget), nil)
	}
	if !fixable || len(cmds) == 0 {
		return probe, spec.PrerequisiteError(fmt.Sprintf("host %s needs manual setup before kardus can use it", sshTarget), nil)
	}
	for _, c := range cmds {
		fmt.Fprintf(a.io.Err, "Running on %s: %s\n", sshTarget, strings.Join(c, " "))
		code, err := a.tr.RunTTY(ctx, sshTarget, c, transport.TTYOptions{Stdin: a.io.In, Stdout: a.io.Err, Stderr: a.io.Err})
		if err != nil {
			return probe, err
		}
		if code != 0 {
			return probe, spec.PrerequisiteError(fmt.Sprintf("bootstrap command %q failed on %s (exit %d)", strings.Join(c, " "), sshTarget, code), nil)
		}
	}
	probe, err := bootstrap.RunProbe(ctx, a.tr, sshTarget)
	if err != nil {
		return probe, err
	}
	if left := bootstrap.Assess(probe); len(left) > 0 {
		msgs := make([]string, 0, len(left))
		for _, p := range left {
			msgs = append(msgs, p.Message)
		}
		return probe, spec.PrerequisiteError(fmt.Sprintf("host %s still has problems after bootstrap: %s", sshTarget, strings.Join(msgs, "; ")), nil)
	}
	return probe, nil
}

func newHostLsCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List registered hosts with arch, Podman version, tags, and reachability",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runHostLs(cmd.Context())
		},
	}
}

type hostRow struct {
	Name          string   `json:"name"`
	SSH           string   `json:"ssh"`
	Tags          []string `json:"tags"`
	Reachable     bool     `json:"reachable"`
	Arch          string   `json:"arch,omitempty"`
	PodmanVersion string   `json:"podman_version,omitempty"`
	AgentVersion  string   `json:"agent_version,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// hostStatus queries one host without pushing a host agent (host ls stays read-only).
func (a *app) hostStatus(ctx context.Context, name string, hc config.HostConfig) hostRow {
	row := hostRow{Name: name, SSH: hc.SSH, Tags: hc.Tags}
	rpc, err := hostclient.Dial(ctx, a.tr, hc.SSH, version.Version)
	if err != nil {
		if hostclient.IsAgentMissing(err) {
			row.Reachable = true
			row.Error = "host agent " + version.Version + " not installed"
		} else {
			row.Error = err.Error()
		}
		return row
	}
	defer rpc.Close()
	row.Reachable = true
	row.AgentVersion = rpc.Hello.AgentVersion
	var info protocol.HostInfo
	if err := rpc.Call(ctx, protocol.MethodHostInfo, nil, &info); err != nil {
		row.Error = err.Error()
		return row
	}
	row.Arch, row.PodmanVersion = info.Arch, info.PodmanVersion
	return row
}

func (a *app) runHostLs(ctx context.Context) error {
	global, err := a.loadGlobal()
	if err != nil {
		return err
	}
	names := sortedHosts(global.Hosts)
	rows := make([]hostRow, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows[i] = a.hostStatus(ctx, n, global.Hosts[n])
		}()
	}
	wg.Wait()
	if a.flags.JSON {
		return a.printJSON(map[string]any{"hosts": rows})
	}
	tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSSH\tTAGS\tARCH\tPODMAN\tSTATUS")
	for _, r := range rows {
		status := "ok"
		if r.Error != "" {
			status = r.Error
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.SSH, strings.Join(r.Tags, ","), dash(r.Arch), dash(r.PodmanVersion), status)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func sortedHosts(hosts map[string]config.HostConfig) []string {
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func newHostRmCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var purge, volumes bool
	cmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a host from global config (keeps remote containers unless --purge is set)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			name := args[0]
			if err := spec.ValidateName("host", name); err != nil {
				return err
			}
			var purged []string
			if purge {
				global, err := a.loadGlobal()
				if err != nil {
					return err
				}
				hc, ok := global.Hosts[name]
				if !ok {
					return spec.UsageError(fmt.Sprintf("unknown host %q", name), nil)
				}
				if global.Owner == "" {
					return spec.UsageError("global owner is unset; cannot identify boxes to purge", nil)
				}
				rpc, err := a.connect(cmd.Context(), hc.SSH, agentOptions{})
				if err != nil {
					return err
				}
				defer rpc.Close()
				var list protocol.BoxListResult
				if err := rpc.Call(cmd.Context(), protocol.MethodBoxList, protocol.BoxListParams{Owner: global.Owner}, &list); err != nil {
					return err
				}
				for _, b := range list.Boxes {
					if err := rpc.Call(cmd.Context(), protocol.MethodBoxRemove, protocol.BoxRemoveParams{ID: b.ID, RemoveVolume: volumes}, nil); err != nil {
						return err
					}
					purged = append(purged, b.ID)
				}
			}
			if err := config.RemoveGlobalHost(a.globalPath(), name); err != nil {
				return err
			}
			cache := scheduler.LoadCache(a.paths.PlacementCacheFile())
			for k, v := range cache.Entries {
				if v == name {
					delete(cache.Entries, k)
				}
			}
			if err := cache.Save(); err != nil {
				a.warnf("cannot update placement cache: %v", err)
			}
			if a.flags.JSON {
				return a.printJSON(map[string]any{"host": name, "removed": true, "purged_boxes": purged})
			}
			if purge {
				fmt.Fprintf(a.io.Out, "Removed host %s from %s and purged %d box(es)\n", name, a.globalPath(), len(purged))
			} else {
				fmt.Fprintf(a.io.Out, "Removed host %s from %s (containers on the host are kept)\n", name, a.globalPath())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "Remove all Kardus boxes owned by this user on the host before unregistering it")
	cmd.Flags().BoolVar(&volumes, "volumes", false, "With --purge, also remove /workspace volumes")
	return cmd
}

func newHostCheckCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var prune bool
	cmd := &cobra.Command{
		Use:   "check [name]",
		Short: "Verify SSH, Podman >= 4.9, subuid, cgroups v2, linger, and firewalls",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runHostCheck(cmd.Context(), firstArg(args), prune)
		},
	}
	cmd.Flags().BoolVar(&prune, "prune", false, "Remove unused older host agent versions from the host")
	return cmd
}

// Check is one host check result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass, warn, fail
	Detail string `json:"detail,omitempty"`
}

type hostCheckResult struct {
	Host   string   `json:"host"`
	Checks []Check  `json:"checks"`
	Pruned []string `json:"pruned_agents,omitempty"`
}

// evaluateHost turns host.info into pass/warn/fail checks (docs/02 section 8).
func evaluateHost(info protocol.HostInfo) []Check {
	var out []Check
	add := func(name string, ok bool, failStatus, passDetail, failDetail string) {
		if ok {
			out = append(out, Check{Name: name, Status: "pass", Detail: passDetail})
		} else {
			out = append(out, Check{Name: name, Status: failStatus, Detail: failDetail})
		}
	}
	v, ok := hostfacts.ParseVersion(info.PodmanVersion)
	podmanDetail := fmt.Sprintf("Podman %s (need >= 4.9)", dash(info.PodmanVersion))
	add("podman", ok && hostfacts.AtLeast(v, hostfacts.MinPodman), "fail", podmanDetail, podmanDetail)
	add("rootless", info.Rootless, "fail", "rootless mode active", "Podman must run rootless")
	add("cgroups-v2", info.CgroupVersion == 2, "fail", "cgroup v2 active", "need cgroup v2: add systemd.unified_cgroup_hierarchy=1 to the kernel command line and reboot")
	var missing []string
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(info.CgroupControllers, c) {
			missing = append(missing, c)
		}
	}
	cgPass := "delegated: " + strings.Join(info.CgroupControllers, " ")
	cgFail := cgPass + missingHint(missing, "; delegate cpu cpuset io memory pids in /etc/systemd/system/user@.service.d/delegate.conf")
	add("cgroup-controllers", len(missing) == 0, "fail", cgPass, cgFail)
	subDetail := fmt.Sprintf("subuid %d, subgid %d (need >= %d)", info.SubUIDCount, info.SubGIDCount, hostfacts.MinSubIDs)
	add("subuid", info.SubUIDCount >= hostfacts.MinSubIDs && info.SubGIDCount >= hostfacts.MinSubIDs, "fail", subDetail, subDetail)
	add("subuid-overlap", !info.SubIDOverlap, "fail", "no overlapping subordinate ID ranges", "subordinate ID ranges must not overlap other users")
	if info.Systemd {
		add("linger", info.Linger, "fail", "enabled for "+info.User, "run: sudo loginctl enable-linger "+info.User)
	}
	inotifyDetail := fmt.Sprintf("max_user_watches %d, max_user_instances %d", info.InotifyMaxUserWatches, info.InotifyMaxUserInstances)
	add("inotify", info.InotifyMaxUserWatches >= 524288, "warn", inotifyDetail, inotifyDetail)
	out = append(out, Check{Name: "selinux", Status: "pass", Detail: info.SELinux})
	if len(info.CDIGPUs) > 0 {
		out = append(out, Check{Name: "cdi-gpus", Status: "pass", Detail: strings.Join(info.CDIGPUs, ", ")})
	}
	add("firewall", len(info.MissingFirewall) == 0, "fail", "all running boxes have namespace firewall rules", "running boxes without namespace firewall rules: "+dash(strings.Join(info.MissingFirewall, ", ")))
	for _, w := range info.Warnings {
		out = append(out, Check{Name: "warning", Status: "warn", Detail: w})
	}
	return out
}

func missingHint(missing []string, hint string) string {
	if len(missing) == 0 {
		return ""
	}
	return " (missing " + strings.Join(missing, " ") + ")" + hint
}

func (a *app) runHostCheck(ctx context.Context, only string, prune bool) error {
	global, err := a.loadGlobal()
	if err != nil {
		return err
	}
	names := sortedHosts(global.Hosts)
	if only != "" {
		if _, ok := global.Hosts[only]; !ok {
			return spec.UsageError(fmt.Sprintf("unknown host %q", only), nil)
		}
		names = []string{only}
	}
	if len(names) == 0 {
		return spec.UsageError("no hosts are registered; run kardus host add <name> <ssh>", nil)
	}
	var results []hostCheckResult
	failed := false
	for _, n := range names {
		r := hostCheckResult{Host: n}
		sshTarget := global.Hosts[n].SSH
		rpc, err := a.connect(ctx, sshTarget, agentOptions{})
		if err != nil {
			r.Checks = []Check{{Name: "ssh", Status: "fail", Detail: err.Error()}}
		} else {
			var info protocol.HostInfo
			err = rpc.Call(ctx, protocol.MethodHostInfo, nil, &info)
			_ = rpc.Close()
			if err != nil {
				r.Checks = []Check{{Name: "ssh", Status: "pass"}, {Name: "host-info", Status: "fail", Detail: err.Error()}}
			} else {
				r.Checks = append([]Check{{Name: "ssh", Status: "pass", Detail: "host agent " + version.Version}}, evaluateHost(info)...)
			}
			home, _, hErr := bootstrap.HomeAndArch(ctx, a.tr, sshTarget)
			if hErr == nil {
				hErr = bootstrap.EnsureAgentExecutable(ctx, a.tr, sshTarget, home, version.Version)
			}
			if hErr != nil {
				r.Checks = append(r.Checks, Check{Name: "agent-mode", Status: "fail", Detail: hErr.Error()})
			} else {
				r.Checks = append(r.Checks, Check{Name: "agent-mode", Status: "pass", Detail: "host agent binary mode 0755"})
			}
			if prune {
				if hErr != nil {
					r.Checks = append(r.Checks, Check{Name: "agent-prune", Status: "fail", Detail: hErr.Error()})
				} else if pruned, pErr := bootstrap.PruneOldAgents(ctx, a.tr, sshTarget, home, version.Version); pErr != nil {
					r.Checks = append(r.Checks, Check{Name: "agent-prune", Status: "fail", Detail: pErr.Error()})
				} else {
					r.Pruned = pruned
					detail := "no older host agent versions found"
					if len(pruned) > 0 {
						detail = "removed: " + strings.Join(pruned, ", ")
					}
					r.Checks = append(r.Checks, Check{Name: "agent-prune", Status: "pass", Detail: detail})
				}
			}
		}
		for _, c := range r.Checks {
			failed = failed || c.Status == "fail"
		}
		results = append(results, r)
	}

	if a.flags.JSON {
		if err := a.printJSON(map[string]any{"hosts": results}); err != nil {
			return err
		}
	} else {
		for _, r := range results {
			fmt.Fprintf(a.io.Out, "%s:\n", r.Host)
			tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
			for _, c := range r.Checks {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
			}
			_ = tw.Flush()
		}
	}
	if failed {
		return spec.PrerequisiteError("one or more host checks failed", nil)
	}
	return nil
}
