package spec

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/distribution/reference"
)

var (
	namePattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	envKeyPattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	tagPattern          = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,62}$`)
	portPattern         = regexp.MustCompile(`^[0-9]{1,5}$`)
	dnsLabelPattern     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	branchPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)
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

// SanitizeName turns free text such as a directory name into a string that passes
// ValidateName, or returns fallback when nothing usable remains.
func SanitizeName(name, fallback string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	if s == "" {
		return fallback
	}
	return s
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

// ValidateNetworkAllowEntry checks that an egress allow rule has the form host:port.
func ValidateNetworkAllowEntry(entry string) error {
	_, err := CanonicalNetworkAllowEntry(entry)
	return err
}

// CanonicalNetworkAllowEntry validates an egress allow rule and returns its canonical form.
// The host must be a DNS hostname or a single IP address (IPv6 in brackets). Wildcards,
// CIDR ranges, and leading hyphens are rejected so later firewall and proxy layers never
// widen a rule. Hostnames are lowercased and IP addresses are printed in canonical form.
func CanonicalNetworkAllowEntry(entry string) (string, error) {
	invalid := func(reason string) (string, error) {
		return "", UsageError(fmt.Sprintf("invalid network.allow entry %q: %s", entry, reason), nil)
	}
	if entry == "" || strings.ContainsAny(entry, shellMetachars) {
		return invalid("expected host:port")
	}
	host, portStr, err := net.SplitHostPort(entry)
	if err != nil {
		return invalid("expected host:port")
	}
	if !portPattern.MatchString(portStr) {
		return invalid(fmt.Sprintf("invalid port %q", portStr))
	}
	port, _ := strconv.Atoi(portStr)
	if port < 1 || port > 65535 {
		return invalid(fmt.Sprintf("invalid port %q", portStr))
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return invalid("IPv6 zones are not allowed")
		}
		return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)), nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) == 0 || len(host) > 253 {
		return invalid("host must be a DNS name or IP address")
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return invalid("host must be a DNS name or IP address (no wildcards or CIDR ranges)")
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// ValidateTag enforces the host tag syntax used by hosts.<name>.tags and boxes.<name>.need,
// for example "gpu", "high-ram", or "arch:amd64".
func ValidateTag(tag string) error {
	if !tagPattern.MatchString(tag) {
		return UsageError(fmt.Sprintf("invalid tag %q: must match %s", tag, tagPattern), nil)
	}
	return nil
}

// ValidateBranchPrefix checks sync.branch_prefix. The prefix is placed in the fetch refspec
// "+refs/heads/<prefix>*:refs/remotes/kardus/<prefix>*", so it must not contain refspec
// syntax (":", "*", "+") or sequences that Git rejects in ref names. Otherwise a project
// manifest could map box branches onto local branches such as main (docs/02 section 7.3).
func ValidateBranchPrefix(prefix string) error {
	invalid := UsageError(fmt.Sprintf("invalid sync.branch_prefix %q: use letters, digits, '.', '_', '-', and '/' separators", prefix), nil)
	if prefix == "" {
		return nil
	}
	if !branchPrefixPattern.MatchString(prefix) || strings.Contains(prefix, "..") ||
		strings.Contains(prefix, "//") || strings.Contains(prefix, "/.") || strings.Contains(prefix, ".lock") {
		return invalid
	}
	return nil
}

// ValidateAbsPath checks that a box shell or workdir is a clean absolute path without control bytes.
func ValidateAbsPath(field, p string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return UsageError(fmt.Sprintf("invalid %s %q: must be an absolute path", field, p), nil)
	}
	return nil
}
