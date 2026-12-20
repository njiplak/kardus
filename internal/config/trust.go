package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"ilzam.dev/kardus/internal/spec"
)

// TrustRecord stores the approved bare env names, network.allow domains, and local manifest
// content hash for one repository path.
type TrustRecord struct {
	EnvNames            []string `json:"env_names,omitempty"`
	NetworkAllow        []string `json:"network_allow,omitempty"`
	LocalManifestSHA256 string   `json:"local_manifest_sha256,omitempty"`
}

// TrustStore persists repository trust approvals at $XDG_STATE_HOME/kardus/trust.json.
type TrustStore struct {
	path    string
	Records map[string]TrustRecord `json:"records"`
}

// LoadTrustStore reads trust.json if present, or initializes an empty store if missing.
func LoadTrustStore(path string) (*TrustStore, error) {
	ts := &TrustStore{path: path}
	if err := ts.reload(); err != nil {
		return nil, err
	}
	return ts, nil
}

func (ts *TrustStore) reload() error {
	ts.Records = make(map[string]TrustRecord)
	data, err := os.ReadFile(ts.path)
	if err != nil {
		if isNotExist(err) {
			return nil
		}
		return fmt.Errorf("read trust store %s: %w", ts.path, err)
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, ts); err != nil {
		return spec.UsageError(fmt.Sprintf("corrupt trust store %s", ts.path), err)
	}
	if ts.Records == nil {
		ts.Records = make(map[string]TrustRecord)
	}
	return nil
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

// LocalPending reports whether req carries ./kardus.local.yml content that is not approved.
// Any change to the file content needs a new approval.
func (ts *TrustStore) LocalPending(req TrustRequirements) bool {
	return req.LocalSHA256 != "" && ts.Records[canonicalRepoKey(req.RepoPath)].LocalManifestSHA256 != req.LocalSHA256
}

// RequireApproved verifies that req is already trusted, failing with ExitPolicyTrust (code 3)
// when scripted modes (--json or kardus-mcp) encounter unapproved entries.
func (ts *TrustStore) RequireApproved(req TrustRequirements) error {
	missingEnv, missingAllow := ts.Check(req)
	if len(missingEnv) > 0 || len(missingAllow) > 0 {
		return spec.PolicyError(
			fmt.Sprintf("project manifest requires trust approval (unapproved env: %v, unapproved network.allow: %v)", missingEnv, missingAllow),
			nil,
		).WithReason(spec.ReasonTrustRequired, "run the same kardus command in a terminal without --json and approve the prompt")
	}
	if ts.LocalPending(req) {
		return spec.PolicyError(
			fmt.Sprintf("local manifest %s is new or changed and requires trust approval (run kardus up interactively to review it)", req.LocalPath),
			nil,
		).WithReason(spec.ReasonTrustRequired, "run the same kardus command in a terminal without --json and approve the prompt")
	}
	return nil
}

// Approve merges the newly approved sets into the repository record and writes trust.json
// atomically (0600). It holds a file lock and re-reads the store first, so approvals made
// by another kardus process since LoadTrustStore are kept.
func (ts *TrustStore) Approve(req TrustRequirements) error {
	return withFileLock(ts.path, func() error {
		if err := ts.reload(); err != nil {
			return err
		}
		key := canonicalRepoKey(req.RepoPath)
		rec := ts.Records[key]
		rec.EnvNames = sortedUnion(rec.EnvNames, req.EnvNames)
		rec.NetworkAllow = sortedUnion(rec.NetworkAllow, req.NetworkAllow)
		if req.LocalSHA256 != "" {
			rec.LocalManifestSHA256 = req.LocalSHA256
		}
		ts.Records[key] = rec
		return ts.write()
	})
}

// Save writes trust.json atomically with mode 0600 while holding the store lock.
func (ts *TrustStore) Save() error {
	return withFileLock(ts.path, ts.write)
}

func (ts *TrustStore) write() error {
	raw, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic(ts.path, raw, 0o600); err != nil {
		return fmt.Errorf("write trust store: %w", err)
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
