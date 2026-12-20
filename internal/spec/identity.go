package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	ScopeProject = "project"
	ScopeGlobal  = "global"
)

// Identity uniquely identifies a Kardus box across workstations and hosts.
type Identity struct {
	Scope     string `json:"scope"`
	Owner     string `json:"owner"`
	Project   string `json:"project"`
	ProjectID string `json:"project_id"`
	Box       string `json:"box"`
}

// Hash returns the deterministic 12-hex-character identifier for this box:
// first 12 hex characters of SHA-256(scope + "\0" + owner + "\0" + project_id + "\0" + box).
func (id Identity) Hash() string {
	return DeriveHash(id.Scope, id.Owner, id.ProjectID, id.Box)
}

func (id Identity) ContainerName() string { return ContainerName(id.Hash()) }
func (id Identity) VolumeName() string    { return VolumeName(id.Hash()) }
func (id Identity) NetworkName() string   { return NetworkName(id.Hash()) }

// DeriveHash computes the 12-hex-character SHA-256 prefix defined in docs/03-config-kardus-yml.md section 8.
func DeriveHash(scope, owner, projectID, box string) string {
	if scope == ScopeGlobal {
		projectID = ""
	}
	sum := sha256.Sum256([]byte(scope + "\x00" + owner + "\x00" + projectID + "\x00" + box))
	return hex.EncodeToString(sum[:])[:12]
}

func ContainerName(hash string) string { return "kardus-" + hash }
func VolumeName(hash string) string    { return "kardus-vol-" + hash }
func NetworkName(hash string) string   { return "kardus-net-" + hash }
func ProxyName(hash string) string     { return "kardus-" + hash + "-proxy" }
func SidecarName(hash, service string) string {
	return "kardus-" + hash + "-svc-" + service
}

// NormalizeGitRemoteURL applies the four deterministic normalization rules from
// docs/03-config-kardus-yml.md section 8.1 so SSH, HTTPS, and SCP-style remotes
// yield the exact same project_id.
func NormalizeGitRemoteURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", UsageError("git remote URL must not be empty", nil)
	}

	// Rule 1: Remove the transport scheme.
	hadScheme := false
	for _, scheme := range []string{"https://", "http://", "ssh://", "git://"} {
		if len(s) >= len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) {
			s = s[len(scheme):]
			hadScheme = true
			break
		}
	}

	// Rule 2: Remove any username prefix before the host (e.g., git@).
	firstSlash := strings.IndexByte(s, '/')
	firstColon := strings.IndexByte(s, ':')
	authorityEnd := len(s)
	if firstSlash >= 0 && firstSlash < authorityEnd {
		authorityEnd = firstSlash
	}
	if !hadScheme && firstColon >= 0 && firstColon < authorityEnd {
		authorityEnd = firstColon
	}
	if at := strings.LastIndexByte(s[:authorityEnd], '@'); at >= 0 {
		s = s[at+1:]
	}

	// Rule 3: Replace SCP-style ":" host separator with "/" and lowercase hostname.
	if !hadScheme {
		slashIdx := strings.IndexByte(s, '/')
		colonIdx := strings.IndexByte(s, ':')
		if colonIdx >= 0 && (slashIdx < 0 || colonIdx < slashIdx) {
			s = s[:colonIdx] + "/" + s[colonIdx+1:]
		}
	}

	if slashIdx := strings.IndexByte(s, '/'); slashIdx >= 0 {
		host := strings.ToLower(s[:slashIdx])
		rest := s[slashIdx+1:]
		// Strip default/empty segments only at the boundary.
		s = host + "/" + strings.TrimLeft(rest, "/")
	} else {
		s = strings.ToLower(s)
	}

	// Rule 4: Remove trailing "/" and ".git" suffix.
	s = strings.TrimRight(s, "/")
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimRight(s, "/")

	if s == "" {
		return "", UsageError(fmt.Sprintf("git remote URL %q normalized to empty project_id", raw), nil)
	}
	return s, nil
}
