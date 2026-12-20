package spec

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/distribution/reference"
)

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

const shellMetachars = ";|&$`()<>\\'\"\n\r\t \x00"

// Network isolation modes ordered from least strict to most strict.
const (
	NetworkBridge     = "bridge"
	NetworkRestricted = "restricted"
	NetworkNone       = "none"
)

// NetworkModeRank returns the strictness level of a network mode (higher is stricter).
func NetworkModeRank(mode string) (int, bool) {
	switch mode {
	case NetworkBridge:
		return 1, true
	case NetworkRestricted:
		return 2, true
	case NetworkNone:
		return 3, true
	default:
		return 0, false
	}
}

// ValidateName enforces ^[a-z0-9][a-z0-9-]{0,62}$ for hosts, boxes, templates, snapshots, services, and owner.
func ValidateName(kind, value string) error {
	if !namePattern.MatchString(value) {
		return UsageError(fmt.Sprintf("invalid %s name %q: must match ^[a-z0-9][a-z0-9-]{0,62}$", kind, value), nil)
	}
	return nil
}

// ValidateEnvKey enforces ^[A-Za-z_][A-Za-z0-9_]*$ for environment variable names.
func ValidateEnvKey(key string) error {
	if !envKeyPattern.MatchString(key) {
		return UsageError(fmt.Sprintf("invalid env key %q: must match ^[A-Za-z_][A-Za-z0-9_]*$", key), nil)
	}
	return nil
}

// ValidateEnvValue rejects newlines and NUL bytes per docs/02-security-and-os-portability.md section 6.
func ValidateEnvValue(key, val string) error {
	if strings.ContainsRune(val, '\n') || strings.ContainsRune(val, '\x00') {
		return UsageError(fmt.Sprintf("invalid env value for %q: newline and NUL bytes are forbidden", key), nil)
	}
	return nil
}

// ParseEnvEntry parses either a bare KEY or a literal KEY=VALUE entry.
func ParseEnvEntry(entry string) (key string, value string, hasValue bool, err error) {
	if k, v, ok := strings.Cut(entry, "="); ok {
		if err := ValidateEnvKey(k); err != nil {
			return "", "", false, err
		}
		if err := ValidateEnvValue(k, v); err != nil {
			return "", "", false, err
		}
		return k, v, true, nil
	}
	if err := ValidateEnvKey(entry); err != nil {
		return "", "", false, err
	}
	return entry, "", false, nil
}

// ValidateImageRef checks an OCI container image reference for shell metacharacters
// and valid OCI syntax, returning the normalized registry domain and full reference.
func ValidateImageRef(raw string) (domain string, normalized string, err error) {
	if raw == "" {
		return "", "", UsageError("container image must not be empty", nil)
	}
	if strings.ContainsAny(raw, shellMetachars) {
		return "", "", UsageError(fmt.Sprintf("invalid container image %q: contains forbidden characters", raw), nil)
	}
	named, parseErr := reference.ParseNormalizedNamed(raw)
	if parseErr != nil {
		return "", "", UsageError(fmt.Sprintf("invalid container image %q", raw), parseErr)
	}
	return reference.Domain(named), named.String(), nil
}

// ValidatePort checks that a TCP/UDP port number is in 1..65535.
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return UsageError(fmt.Sprintf("invalid port %d: must be between 1 and 65535", port), nil)
	}
	return nil
}

// ValidateNetworkAllowEntry checks that an egress allow rule has the form host:port
// with a safe hostname/IP and valid TCP port.
func ValidateNetworkAllowEntry(entry string) error {
	if entry == "" || strings.ContainsAny(entry, shellMetachars) {
		return UsageError(fmt.Sprintf("invalid network.allow entry %q", entry), nil)
	}
	host, portStr, err := net.SplitHostPort(entry)
	if err != nil {
		return UsageError(fmt.Sprintf("invalid network.allow entry %q: expected host:port", entry), err)
	}
	if host == "" {
		return UsageError(fmt.Sprintf("invalid network.allow entry %q: empty host", entry), nil)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return UsageError(fmt.Sprintf("invalid network.allow entry %q: invalid port %q", entry, portStr), nil)
	}
	return nil
}
