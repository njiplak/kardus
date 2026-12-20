package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"ilzam.dev/kardus/internal/spec"
)

// TrustRecord stores the approved bare env names and network.allow domains for one repository path.
type TrustRecord struct {
	EnvNames     []string `json:"env_names,omitempty"`
	NetworkAllow []string `json:"network_allow,omitempty"`
}

// TrustStore persists repository trust approvals at $XDG_STATE_HOME/kardus/trust.json.
type TrustStore struct {
	path    string
	Records map[string]TrustRecord `json:"records"`
}

// LoadTrustStore reads trust.json if present, or initializes an empty store if missing.
func LoadTrustStore(path string) (*TrustStore, error) {
	ts := &TrustStore{
		path:    path,
		Records: make(map[string]TrustRecord),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if isNotExist(err) {
			return ts, nil
		}
		return nil, fmt.Errorf("read trust store %s: %w", path, err)
	}
	if len(data) == 0 {
		return ts, nil
	}
	if err := json.Unmarshal(data, ts); err != nil {
		return nil, spec.UsageError(fmt.Sprintf("corrupt trust store %s", path), err)
	}
	if ts.Records == nil {
		ts.Records = make(map[string]TrustRecord)
	}
	return ts, nil
}

// Check returns any requested env names or network.allow domains not yet approved for repoPath.
// If the requested sets shrink relative to the approved sets, Check returns empty slices (no re-prompt).
func (ts *TrustStore) Check(req TrustRequirements) (missingEnv []string, missingAllow []string) {
	if len(req.EnvNames) == 0 && len(req.NetworkAllow) == 0 {
		return nil, nil
	}
	key := canonicalRepoKey(req.RepoPath)
	rec := ts.Records[key]

	approvedEnv := make(map[string]struct{}, len(rec.EnvNames))
	for _, k := range rec.EnvNames {
		approvedEnv[k] = struct{}{}
	}
	for _, k := range req.EnvNames {
		if _, ok := approvedEnv[k]; !ok {
			missingEnv = append(missingEnv, k)
		}
	}

	approvedAllow := make(map[string]struct{}, len(rec.NetworkAllow))
	for _, d := range rec.NetworkAllow {
		approvedAllow[d] = struct{}{}
	}
	for _, d := range req.NetworkAllow {
		if _, ok := approvedAllow[d]; !ok {
			missingAllow = append(missingAllow, d)
		}
	}

	slices.Sort(missingEnv)
	slices.Sort(missingAllow)
	return missingEnv, missingAllow
}

// RequireApproved verifies that req is already trusted, failing with ExitPolicyTrust (code 3)
// when scripted modes (--json or kardus-mcp) encounter unapproved entries.
func (ts *TrustStore) RequireApproved(req TrustRequirements) error {
	missingEnv, missingAllow := ts.Check(req)
	if len(missingEnv) == 0 && len(missingAllow) == 0 {
		return nil
	}
	return spec.PolicyError(
		fmt.Sprintf("project manifest requires trust approval (unapproved env: %v, unapproved network.allow: %v)", missingEnv, missingAllow),
		nil,
	)
}

// Approve merges the newly approved sets into the repository record and writes trust.json atomically (0600).
func (ts *TrustStore) Approve(req TrustRequirements) error {
	key := canonicalRepoKey(req.RepoPath)
	rec := ts.Records[key]

	rec.EnvNames = sortedUnion(rec.EnvNames, req.EnvNames)
	rec.NetworkAllow = sortedUnion(rec.NetworkAllow, req.NetworkAllow)
	ts.Records[key] = rec

	return ts.Save()
}

// Save writes trust.json atomically with mode 0600.
func (ts *TrustStore) Save() error {
	if err := os.MkdirAll(filepath.Dir(ts.path), 0o700); err != nil {
		return fmt.Errorf("create trust store dir: %w", err)
	}
	raw, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	tmp := ts.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write trust store temp file: %w", err)
	}
	if err := os.Rename(tmp, ts.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace trust store: %w", err)
	}
	return nil
}

func canonicalRepoKey(repoPath string) string {
	if resolved, err := filepath.EvalSymlinks(repoPath); err == nil {
		return filepath.Clean(resolved)
	}
	if abs, err := filepath.Abs(repoPath); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(repoPath)
}

func sortedUnion(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
