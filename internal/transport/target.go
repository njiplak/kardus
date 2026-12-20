package transport

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"ilzam.dev/kardus/internal/spec"
)

var (
	sshUserPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	sshHostPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,252})$`)
	remoteArgFormat = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,~-]+$`)
)

// Target is a parsed hosts.<name>.ssh value: an ~/.ssh/config alias, user@host, or user@host:port.
type Target struct {
	User string
	Host string
	Port int
}

// ParseTarget validates an SSH target string (docs/03-config-kardus-yml.md section 6).
// It rejects option-like values ("-oProxyCommand=...") and shell metacharacters.
func ParseTarget(raw string) (Target, error) {
	bad := func(reason string) (Target, error) {
		return Target{}, spec.UsageError(fmt.Sprintf("invalid ssh target %q: %s", raw, reason), nil)
	}
	if raw == "" {
		return bad("empty")
	}
	if strings.HasPrefix(raw, "-") {
		return bad("must not start with '-'")
	}

	var t Target
	rest := raw
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		t.User = rest[:at]
		rest = rest[at+1:]
		if !sshUserPattern.MatchString(t.User) {
			return bad("invalid user name")
		}
	}

	hostPart, portPart := rest, ""
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return bad("unterminated IPv6 literal")
		}
		hostPart = rest[1:end]
		if net.ParseIP(hostPart) == nil {
			return bad("invalid IPv6 literal")
		}
		after := rest[end+1:]
		if after != "" {
			if !strings.HasPrefix(after, ":") {
				return bad("unexpected text after IPv6 literal")
			}
			portPart = after[1:]
		}
	} else {
		if strings.Count(rest, ":") > 1 {
			return bad("wrap IPv6 addresses in brackets, for example user@[2001:db8::1]:22")
		}
		if h, p, ok := strings.Cut(rest, ":"); ok {
			hostPart, portPart = h, p
		}
		if !sshHostPattern.MatchString(hostPart) {
			return bad("invalid host name")
		}
	}
	t.Host = hostPart

	if portPart != "" {
		port, err := strconv.Atoi(portPart)
		if err != nil || port < 1 || port > 65535 {
			return bad("invalid port")
		}
		t.Port = port
	}
	return t, nil
}

// Destination returns the ssh destination argument (user@host or alias).
func (t Target) Destination() string {
	if t.User == "" {
		return t.Host
	}
	return t.User + "@" + t.Host
}

// IsRoot reports whether the target logs in as root (docs/02-security-and-os-portability.md section 2.1).
func (t Target) IsRoot() bool { return t.User == "root" }

// ValidateRemoteArgs rejects remote command words that the remote login shell could rewrite.
// The first word must be an absolute or home-relative command path or a plain command name.
func ValidateRemoteArgs(args []string) error {
	if len(args) == 0 {
		return spec.UsageError("remote command must not be empty", nil)
	}
	if strings.HasPrefix(args[0], "-") {
		return spec.UsageError(fmt.Sprintf("remote command %q must not start with '-'", args[0]), nil)
	}
	for _, a := range args {
		if !remoteArgFormat.MatchString(a) {
			return spec.UsageError(fmt.Sprintf("remote command word %q contains characters outside [A-Za-z0-9_./:=@%%+,~-]", a), nil)
		}
	}
	return nil
}
