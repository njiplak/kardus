package config

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// Forbidden privilege-escalation keys rejected with ExitPolicyTrust (code 3)
// in project and local manifests (docs/03-config-kardus-yml.md section 7).
// These keys are not schema fields, so the field registry cannot express them.
var forbiddenPrivilegeKeys = map[string]struct{}{
	"privileged":   {},
	"cap_add":      {},
	"capabilities": {},
	"mounts":       {},
	"volumes":      {},
	"binds":        {},
	"bind_mounts":  {},
	"host_network": {},
	"network_mode": {},
	"pid_mode":     {},
	"ipc_mode":     {},
	"uts_mode":     {},
	"userns_mode":  {},
	"security_opt": {},
	"devices":      {},
}

// ParseGlobalManifest parses and validates ~/.config/kardus/kardus.yml.
func ParseGlobalManifest(data []byte) (*GlobalManifest, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return &GlobalManifest{Version: 1}, nil
	}

	var m GlobalManifest
	if err := yaml.Load(data, &m, yaml.WithKnownFields()); err != nil {
		return nil, spec.UsageError("invalid global manifest", err)
	}
	if err := validateVersion("global manifest", m.Version); err != nil {
		return nil, err
	}
	if m.Owner != "" {
		if err := spec.ValidateName("owner", m.Owner); err != nil {
			return nil, err
		}
	}
	if err := validateMCPConfig(m.MCP); err != nil {
		return nil, err
	}
	for _, hostName := range sortedKeys(m.Hosts) {
		if err := validateHost(hostName, m.Hosts[hostName]); err != nil {
			return nil, err
		}
	}
	if err := validateWorkloads(m.Templates, m.Boxes); err != nil {
		return nil, err
	}
	return &m, nil
}

// ParseProjectManifest enforces all semi-trusted repository safeguards on ./kardus.yml
// BEFORE strict struct decoding so security violations reliably exit with code 3.
func ParseProjectManifest(data []byte) (*ProjectManifest, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, spec.UsageError("project manifest is empty", nil)
	}

	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		return nil, spec.UsageError("invalid project manifest YAML", err)
	}
	if err := rejectYAMLIndirection(&doc); err != nil {
		return nil, err
	}
	if err := auditManifestAST(&doc, sourceProject); err != nil {
		return nil, err
	}

	var m ProjectManifest
	if err := yaml.Load(data, &m, yaml.WithKnownFields()); err != nil {
		return nil, spec.UsageError("invalid project manifest", err)
	}
	if err := validateVersion("project manifest", m.Version); err != nil {
		return nil, err
	}
	if m.Project != "" {
		if err := spec.ValidateName("project", m.Project); err != nil {
			return nil, err
		}
	}
	if err := validateWorkloads(m.Templates, m.Boxes); err != nil {
		return nil, err
	}
	return &m, nil
}

// ParseLocalManifest parses ./kardus.local.yml while still forbidding global sections
// and container privilege escalation fields.
func ParseLocalManifest(data []byte) (*LocalManifest, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return &LocalManifest{Version: 1}, nil
	}

	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		return nil, spec.UsageError("invalid local manifest YAML", err)
	}
	if err := auditManifestAST(&doc, sourceLocal); err != nil {
		return nil, err
	}

	var m LocalManifest
	if err := yaml.Load(data, &m, yaml.WithKnownFields()); err != nil {
		return nil, spec.UsageError("invalid local manifest", err)
	}
	if err := validateVersion("local manifest", m.Version); err != nil {
		return nil, err
	}
	if err := validateWorkloads(m.Templates, m.Boxes); err != nil {
		return nil, err
	}
	return &m, nil
}

func validateVersion(label string, v int) error {
	if v != 0 && v != 1 {
		return spec.UsageError(fmt.Sprintf("%s has unsupported version %d (expected 1)", label, v), nil)
	}
	return nil
}

func validateMCPConfig(mcp MCPConfig) error {
	if mcp.ForwardAgent != nil && *mcp.ForwardAgent {
		return spec.PolicyError("mcp.forward_agent must always be false", nil)
	}
	for _, action := range mcp.AllowedActions {
		if !spec.IsValidMCPAction(action) {
			return spec.UsageError(fmt.Sprintf("unknown mcp.allowed_actions entry %q", action), nil)
		}
	}
	for _, host := range mcp.AllowedHosts {
		if err := spec.ValidateName("host", host); err != nil {
			return err
		}
	}
	return nil
}

func validateHost(hostName string, hc HostConfig) error {
	if err := spec.ValidateName("host", hostName); err != nil {
		return err
	}
	ssh := strings.TrimSpace(hc.SSH)
	if ssh == "" {
		return spec.UsageError(fmt.Sprintf("hosts.%s.ssh must not be empty", hostName), nil)
	}
	if strings.HasPrefix(ssh, "-") || strings.ContainsAny(ssh, shellUnsafeSSH) {
		return spec.UsageError(fmt.Sprintf("hosts.%s.ssh %q must be user@host[:port] or an ssh config alias", hostName, hc.SSH), nil)
	}
	if hc.Runtime != "" {
		if err := validateRuntime(fmt.Sprintf("hosts.%s.runtime", hostName), hc.Runtime); err != nil {
			return err
		}
	}
	for _, tag := range hc.Tags {
		if err := spec.ValidateTag(tag); err != nil {
			return err
		}
	}
	return validateHostPolicy(hostName, hc.Policy)
}

// shellUnsafeSSH lists bytes that never appear in a user@host[:port] target or ssh config alias.
const shellUnsafeSSH = " \t\r\n\x00;|&$`()<>\\'\"*?"

func validateHostPolicy(hostName string, p HostPolicy) error {
	if p.MaxCPUs != nil && !validCPUs(*p.MaxCPUs) {
		return spec.UsageError(fmt.Sprintf("hosts.%s.policy.max_cpus must be a finite positive number", hostName), nil)
	}
	if p.MaxMemory != nil {
		if _, err := parseRAMBytes(*p.MaxMemory); err != nil {
			return spec.UsageError(fmt.Sprintf("hosts.%s.policy.max_memory", hostName), err)
		}
	}
	if p.MaxPIDs != nil && *p.MaxPIDs <= 0 {
		return spec.UsageError(fmt.Sprintf("hosts.%s.policy.max_pids must be positive", hostName), nil)
	}
	return nil
}

// validateWorkloads checks names and sidecar rules for the templates and boxes of one manifest.
func validateWorkloads(templates map[string]TemplateSpec, boxes map[string]BoxSpec) error {
	for _, name := range sortedKeys(templates) {
		if err := spec.ValidateName("template", name); err != nil {
			return err
		}
		if ext := templates[name].Extends; ext != nil {
			if err := spec.ValidateName("template", *ext); err != nil {
				return err
			}
		}
		if err := validateServices("templates."+name, templates[name].Services); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(boxes) {
		if err := spec.ValidateName("box", name); err != nil {
			return err
		}
		if tmpl := boxes[name].Template; tmpl != nil {
			if err := spec.ValidateName("template", *tmpl); err != nil {
				return err
			}
		}
		if err := validateServices("boxes."+name, boxes[name].Services); err != nil {
			return err
		}
	}
	return nil
}

// validateServices enforces Layer 1 sidecar rules: literal KEY=VALUE env only (no bare workstation secrets).
func validateServices(prefix string, services map[string]ServiceSpec) error {
	for _, svcName := range sortedKeys(services) {
		svc := services[svcName]
		if err := spec.ValidateName("service", svcName); err != nil {
			return err
		}
		if svc.Image != nil && *svc.Image != "" {
			if _, _, err := spec.ValidateImageRef(*svc.Image); err != nil {
				return err
			}
		}
		for _, entry := range svc.Env {
			_, _, hasVal, err := spec.ParseEnvEntry(entry)
			if err != nil {
				return err
			}
			if !hasVal {
				return spec.PolicyError(
					fmt.Sprintf("%s.services.%s.env entry %q must be a literal KEY=VALUE (bare workstation env names are forbidden in sidecars)", prefix, svcName, entry),
					nil,
				)
			}
		}
	}
	return nil
}

func rootMapping(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		if doc.Content[0].Kind == yaml.MappingNode {
			return doc.Content[0]
		}
		return nil
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

// rejectYAMLIndirection refuses anchors, aliases, and merge keys in project manifests.
// They let one mapping inject keys into another, which would hide fields from the
// key-by-key audit below. Shared manifests gain little from them, so Kardus forbids them.
func rejectYAMLIndirection(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode {
		return spec.PolicyError(fmt.Sprintf("project manifest cannot use YAML aliases (*%s, line %d)", n.Value, n.Line), nil)
	}
	if n.Anchor != "" {
		return spec.PolicyError(fmt.Sprintf("project manifest cannot use YAML anchors (&%s, line %d)", n.Anchor, n.Line), nil)
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if key := n.Content[i]; key.ShortTag() == "!!merge" {
				return spec.PolicyError(fmt.Sprintf("project manifest cannot use YAML merge keys (<<, line %d)", key.Line), nil)
			}
		}
	}
	for _, child := range n.Content {
		if err := rejectYAMLIndirection(child); err != nil {
			return err
		}
	}
	return nil
}

// auditManifestAST walks a project or local manifest key by key and rejects any key that
// the field registry forbids for that manifest kind, plus container privilege fields.
func auditManifestAST(doc *yaml.Node, src sourceKind) error {
	root := rootMapping(doc)
	if root == nil {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := root.Content[i+1]

		if _, priv := forbiddenPrivilegeKeys[key]; priv {
			return spec.PolicyError(fmt.Sprintf("%s manifest cannot set privilege escalation field %q", src, key), nil)
		}
		if scope, known := scopeOf(key, src); known && scope == forbidden {
			return spec.PolicyError(fmt.Sprintf("%s manifest cannot define %q (%s)", src, key, allowedIn(key)), nil)
		}
		if key == "boxes" || key == "templates" {
			if err := auditNamedWorkloads(key, val, src); err != nil {
				return err
			}
		}
	}
	return nil
}

func auditNamedWorkloads(section string, node *yaml.Node, src sourceKind) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		prefix := section + "." + node.Content[i].Value
		if err := auditWorkloadMapping(prefix, node.Content[i+1], src); err != nil {
			return err
		}
	}
	return nil
}

func auditWorkloadMapping(prefix string, m *yaml.Node, src sourceKind) error {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i].Value
		v := m.Content[i+1]

		if _, priv := forbiddenPrivilegeKeys[k]; priv {
			return spec.PolicyError(fmt.Sprintf("%s cannot set privilege escalation field %q", prefix, k), nil)
		}
		// Templates are box blueprints, so the box field rules apply to their keys too.
		path := boxPathPrefix + k
		if scope, known := scopeOf(path, src); known && scope == forbidden {
			return spec.PolicyError(fmt.Sprintf("%s manifest %s cannot set %q (%s)", src, prefix, k, allowedIn(path)), nil)
		}
		switch {
		case v.Kind != yaml.MappingNode:
		case k == "network":
			if err := auditTrueOnlyKeys(prefix+".network", path, v, src); err != nil {
				return err
			}
		case k == "services":
			for j := 0; j+1 < len(v.Content); j += 2 {
				svcName, svcVal := v.Content[j].Value, v.Content[j+1]
				if svcVal.Kind != yaml.MappingNode {
					continue
				}
				for s := 0; s+1 < len(svcVal.Content); s += 2 {
					if _, priv := forbiddenPrivilegeKeys[svcVal.Content[s].Value]; priv {
						return spec.PolicyError(fmt.Sprintf("%s.services.%s cannot set privilege escalation field %q", prefix, svcName, svcVal.Content[s].Value), nil)
					}
				}
			}
		}
	}
	return nil
}

// auditTrueOnlyKeys rejects false values for registry fields marked trueOnly for this manifest kind.
func auditTrueOnlyKeys(prefix, path string, m *yaml.Node, src sourceKind) error {
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i].Value, m.Content[i+1]
		if scope, _ := scopeOf(path+"."+k, src); scope != trueOnly {
			continue
		}
		var b bool
		if err := v.Decode(&b); err == nil && !b {
			return spec.PolicyError(fmt.Sprintf("%s manifest cannot disable %s.%s", src, prefix, k), nil)
		}
	}
	return nil
}

// allowedIn names the manifest kinds that may set path, for error messages.
func allowedIn(path string) string {
	var kinds []string
	for _, src := range []sourceKind{sourceGlobal, sourceProject, sourceLocal} {
		if scope, _ := scopeOf(path, src); scope != forbidden {
			kinds = append(kinds, src.String())
		}
	}
	if len(kinds) == 0 {
		return "not allowed in any manifest"
	}
	return "allowed only in the " + strings.Join(kinds, " or ") + " manifest"
}
