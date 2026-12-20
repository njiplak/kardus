package runtime

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// FirewallTable is the nftables table Kardus installs in each container network namespace.
const FirewallTable = "kardus"

// Egress ranges blocked by network.block_metadata and network.block_private
// (docs/02-security-and-os-portability.md section 5).
var (
	metadataPrefixes = []string{
		"169.254.169.254/32", // AWS, GCP, Azure, Oracle, DigitalOcean, Hetzner
		"fd00:ec2::254/128",  // AWS IPv6 instance metadata
		"100.100.100.200/32", // Alibaba Cloud
	}
	privatePrefixes = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10", // RFC 6598 shared address space (carrier NAT and Tailscale)
		"169.254.0.0/16",
		"fc00::/7",
		"fe80::/10",
	}
)

// FirewallSpec is the egress rule set for one container network namespace.
// Rules apply in order: established/related and loopback accept, Allow accept, Drop drop.
// When DefaultDrop is true (network.mode: restricted), packets not matched by Allow are dropped.
type FirewallSpec struct {
	// Allow holds the box network subnets so the box still reaches its sidecars and DNS.
	Allow       []string `json:"allow,omitempty"`
	Drop        []string `json:"drop,omitempty"`
	DefaultDrop bool     `json:"default_drop,omitempty"`
}

// BuildRestrictedFirewallSpec builds the default-drop egress rule set for a box and its
// user sidecars in network.mode: restricted. Outbound traffic can reach only the box's
// private network (its managed egress proxy sidecar and local services); all direct
// internet, metadata, and LAN packets are dropped by the chain policy.
func BuildRestrictedFirewallSpec(boxSubnets []string) (FirewallSpec, error) {
	var fs FirewallSpec
	fs.DefaultDrop = true
	for _, s := range boxSubnets {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return FirewallSpec{}, spec.PrerequisiteError(fmt.Sprintf("box network has invalid subnet %q", s), err)
		}
		fs.Allow = append(fs.Allow, p.Masked().String())
	}
	slices.Sort(fs.Allow)
	fs.Allow = slices.Compact(fs.Allow)
	return fs, nil
}

// ProxySpec configures the managed per-box egress filtering proxy sidecar for
// network.mode: restricted (docs/02-security-and-os-portability.md section 5).
type ProxySpec struct {
	Allow         []string `json:"allow,omitempty"`
	BlockMetadata bool     `json:"block_metadata"`
	BlockPrivate  bool     `json:"block_private"`
}

// Encode encodes ProxySpec as base64url JSON for container arguments.
func (s ProxySpec) Encode() (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeProxySpec parses and validates a base64url JSON ProxySpec.
func DecodeProxySpec(encoded string) (ProxySpec, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return ProxySpec{}, spec.UsageError("invalid proxy spec encoding", err)
	}
	var s ProxySpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return ProxySpec{}, spec.UsageError("invalid proxy spec JSON", err)
	}
	for _, entry := range s.Allow {
		if err := spec.ValidateNetworkAllowEntry(entry); err != nil {
			return ProxySpec{}, err
		}
	}
	return s, nil
}

// BuildFirewallSpec derives the egress rules for a box from its network policy and
// the subnets of its dedicated box network.
func BuildFirewallSpec(n protocol.NetworkParams, boxSubnets []string) (FirewallSpec, error) {
	var fs FirewallSpec
	for _, s := range boxSubnets {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return FirewallSpec{}, spec.PrerequisiteError(fmt.Sprintf("box network has invalid subnet %q", s), err)
		}
		fs.Allow = append(fs.Allow, p.Masked().String())
	}
	if n.BlockMetadata {
		fs.Drop = append(fs.Drop, metadataPrefixes...)
	}
	if n.BlockPrivate {
		fs.Drop = append(fs.Drop, privatePrefixes...)
	}
	slices.Sort(fs.Allow)
	fs.Allow = slices.Compact(fs.Allow)
	fs.Drop = slices.Compact(fs.Drop)
	return fs, nil
}

// Prefixes parses Allow and Drop into netip prefixes.
func (fs FirewallSpec) Prefixes() (allow, drop []netip.Prefix, err error) {
	for _, s := range fs.Allow {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid allow prefix %q: %w", s, err)
		}
		allow = append(allow, p.Masked())
	}
	for _, s := range fs.Drop {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid drop prefix %q: %w", s, err)
		}
		drop = append(drop, p.Masked())
	}
	return allow, drop, nil
}

// Encode returns the spec as base64url JSON for the "agent firewall --spec" re-exec.
func (fs FirewallSpec) Encode() (string, error) {
	raw, err := json.Marshal(fs)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeFirewallSpec parses the value produced by Encode.
func DecodeFirewallSpec(s string) (FirewallSpec, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return FirewallSpec{}, spec.UsageError("invalid firewall spec encoding", err)
	}
	var fs FirewallSpec
	if err := json.Unmarshal(raw, &fs); err != nil {
		return FirewallSpec{}, spec.UsageError("invalid firewall spec JSON", err)
	}
	if _, _, err := fs.Prefixes(); err != nil {
		return FirewallSpec{}, spec.UsageError("invalid firewall spec", err)
	}
	return fs, nil
}
