package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
)

// PruneOldAgents removes unused host agent version directories under
// <home>/.local/share/kardus/agent/ except keepVersion (docs/04 section 1.1 & 3.1).
func PruneOldAgents(ctx context.Context, tr transport.Transport, target, home, keepVersion string) ([]string, error) {
	if !homePattern.MatchString(home) {
		return nil, spec.PrerequisiteError(fmt.Sprintf("invalid remote home %q", home), nil)
	}
	if err := hostclient.ValidateAgentVersion(keepVersion); err != nil {
		return nil, err
	}
	agentRoot := strings.TrimRight(home, "/") + "/" + hostclient.AgentDir

	res, err := transport.Output(ctx, tr, target, []string{"ls", "-1", "/dev/null", agentRoot}, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 255 {
		return nil, spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
	}
	if res.ExitCode != 0 {
		return nil, nil
	}

	versions := parseAgentDirListing(res.Stdout, agentRoot)
	var pruned []string
	for _, ver := range versions {
		if ver == keepVersion {
			continue
		}
		if err := hostclient.ValidateAgentVersion(ver); err != nil {
			continue
		}
		dir := agentRoot + "/" + ver
		rmRes, err := transport.Output(ctx, tr, target, []string{"rm", "-rf", dir}, nil)
		if err != nil {
			return pruned, err
		}
		if rmRes.ExitCode == 255 {
			return pruned, spec.TransportError(fmt.Sprintf("ssh to %s failed during prune: %s", target, strings.TrimSpace(rmRes.Stderr)), nil)
		}
		if rmRes.ExitCode != 0 {
			return pruned, spec.PrerequisiteError(fmt.Sprintf("prune %s on %s failed (exit %d): %s", dir, target, rmRes.ExitCode, strings.TrimSpace(rmRes.Stderr)), nil)
		}
		pruned = append(pruned, ver)
	}
	slices.Sort(pruned)
	return pruned, nil
}

// parseAgentDirListing extracts entries after the "<agentRoot>:\n" header printed by
// "ls -1 /dev/null <agentRoot>", discarding any preceding login shell noise.
func parseAgentDirListing(out []byte, agentRoot string) []string {
	header := agentRoot + ":\n"
	s := string(out)
	idx := strings.LastIndex(s, header)
	if idx < 0 {
		return nil
	}
	body := s[idx+len(header):]
	var outList []string
	for _, line := range strings.Split(body, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		outList = append(outList, entry)
	}
	return outList
}
