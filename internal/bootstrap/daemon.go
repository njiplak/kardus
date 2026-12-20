package bootstrap

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
)

// HighestAgentVersion scans <home>/.local/share/kardus/agent/ and returns the highest
// installed semantic version, falling back to currentVersion when none is higher
// (docs/01-architecture.md section 8.2).
func HighestAgentVersion(ctx context.Context, tr transport.Transport, target, home, currentVersion string) (string, error) {
	if !homePattern.MatchString(home) {
		return "", spec.PrerequisiteError(fmt.Sprintf("invalid remote home %q", home), nil)
	}
	if err := hostclient.ValidateAgentVersion(currentVersion); err != nil {
		return "", err
	}
	agentRoot := strings.TrimRight(home, "/") + "/" + hostclient.AgentDir
	res, err := transport.Output(ctx, tr, target, []string{"ls", "-1", "/dev/null", agentRoot}, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode == 255 {
		return "", spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
	}
	best := currentVersion
	bestVer, bestOK := hostfacts.ParseVersion(currentVersion)
	for _, entry := range parseAgentDirListing(res.Stdout, agentRoot) {
		if hostclient.ValidateAgentVersion(entry) != nil {
			continue
		}
		v, ok := hostfacts.ParseVersion(entry)
		if !ok {
			continue
		}
		if !bestOK || compareVersion(v, bestVer) > 0 {
			best, bestVer, bestOK = entry, v, true
		}
	}
	return best, nil
}

func compareVersion(a, b [3]int) int {
	for i := range 3 {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// DaemonUnitContent renders the systemd --user unit for "kardus agent daemon".
// Delegate=yes propagates the user manager's cgroup controllers (cpu, memory, pids) into
// the daemon's cgroup (matching upstream podman.service) so rootless Podman can enforce
// resource limits. KillMode=process ensures upgrading or restarting the daemon leaves
// running box containers untouched.
func DaemonUnitContent(home, agentVersion string) string {
	bin := strings.TrimRight(home, "/") + "/" + hostclient.AgentDir + "/" + agentVersion + "/kardus"
	return fmt.Sprintf(`[Unit]
Description=Kardus Host Agent Daemon (%s)
After=default.target

[Service]
Type=simple
ExecStart=%s agent daemon
Restart=on-failure
RestartSec=2
KillMode=process
Delegate=yes

[Install]
WantedBy=default.target
`, agentVersion, bin)
}

// InstallDaemonUnit writes ~/.config/systemd/user/kardus-agent.service and enables/restarts
// the user-level daemon cleanly without stopping running box containers.
func InstallDaemonUnit(ctx context.Context, tr transport.Transport, target, home, agentVersion string) error {
	if !homePattern.MatchString(home) {
		return spec.PrerequisiteError(fmt.Sprintf("invalid remote home %q", home), nil)
	}
	if err := hostclient.ValidateAgentVersion(agentVersion); err != nil {
		return err
	}
	unitDir := strings.TrimRight(home, "/") + "/.config/systemd/user"
	unitPath := unitDir + "/kardus-agent.service"
	content := DaemonUnitContent(home, agentVersion)

	run := func(stdin []byte, args ...string) error {
		var r *bytes.Reader
		if stdin != nil {
			r = bytes.NewReader(stdin)
		}
		var res transport.Result
		var err error
		if r != nil {
			res, err = transport.Output(ctx, tr, target, args, r)
		} else {
			res, err = transport.Output(ctx, tr, target, args, nil)
		}
		if err != nil {
			return err
		}
		if res.ExitCode == 255 {
			return spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
		}
		if res.ExitCode != 0 {
			return spec.PrerequisiteError(fmt.Sprintf("command %q failed on %s (exit %d): %s", strings.Join(args, " "), target, res.ExitCode, strings.TrimSpace(res.Stderr)), nil)
		}
		return nil
	}

	if err := run(nil, "mkdir", "-p", "-m", "0700", unitDir); err != nil {
		return err
	}
	if err := run([]byte(content), "dd", "of="+unitPath, "bs=4096"); err != nil {
		return err
	}
	if err := run(nil, "chmod", "0644", unitPath); err != nil {
		return err
	}
	if err := run(nil, "systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	if err := run(nil, "systemctl", "--user", "enable", "kardus-agent.service"); err != nil {
		return err
	}
	return run(nil, "systemctl", "--user", "restart", "kardus-agent.service")
}
