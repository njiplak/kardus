package config

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// Forbidden privilege-escalation keys rejected with ExitPolicyTrust (code 3)
// in project and local manifests (docs/03-config-kardus-yml.md section 7).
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

var forbiddenProjectRootKeys = map[string]struct{}{
	"owner":    {},
	"hosts":    {},
	"defaults": {},
	"mcp":      {},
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
	for hostName, hc := range m.Hosts {
		if err := spec.ValidateName("host", hostName); err != nil {
			return nil, err
		}
		if strings.TrimSpace(hc.SSH) == "" {
			return nil, spec.UsageError(fmt.Sprintf("hosts.%s.ssh must not be empty", hostName), nil)
		}
		if hc.Runtime != "" && hc.Runtime != "podman" && hc.Runtime != "incus" && hc.Runtime != "docker" {
			return nil, spec.UsageError(fmt.Sprintf("hosts.%s.runtime %q is unsupported", hostName, hc.Runtime), nil)
		}
		if err := validateHostPolicy(hostName, hc.Policy); err != nil {
			return nil, err
		}
	}
	for tmplName, tmpl := range m.Templates {
		if err := spec.ValidateName("template", tmplName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("templates.%s", tmplName), tmpl.Services); err != nil {
			return nil, err
		}
	}
	for boxName, box := range m.Boxes {
		if err := spec.ValidateName("box", boxName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("boxes.%s", boxName), box.Services); err != nil {
			return nil, err
		}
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
	if err := auditProjectAST(&doc); err != nil {
		return nil, err
	}

	var m ProjectManifest
	if err := yaml.Load(data, &m, yaml.WithKnownFields()); err != nil {
		return nil, spec.UsageError("invalid project manifest", err)
	}
	if err := validateVersion("project manifest", m.Version); err != nil {
		return nil, err
	}
	markPresenceFromAST(&doc, m.Boxes)

	for tmplName, tmpl := range m.Templates {
		if err := spec.ValidateName("template", tmplName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("templates.%s", tmplName), tmpl.Services); err != nil {
			return nil, err
		}
	}
	for boxName, box := range m.Boxes {
		if err := spec.ValidateName("box", boxName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("boxes.%s", boxName), box.Services); err != nil {
			return nil, err
		}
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
	if err := auditLocalAST(&doc); err != nil {
		return nil, err
	}

	var m LocalManifest
	if err := yaml.Load(data, &m, yaml.WithKnownFields()); err != nil {
		return nil, spec.UsageError("invalid local manifest", err)
	}
	if err := validateVersion("local manifest", m.Version); err != nil {
		return nil, err
	}
	markPresenceFromAST(&doc, m.Boxes)

	for tmplName, tmpl := range m.Templates {
		if err := spec.ValidateName("template", tmplName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("templates.%s", tmplName), tmpl.Services); err != nil {
			return nil, err
		}
	}
	for boxName, box := range m.Boxes {
		if err := spec.ValidateName("box", boxName); err != nil {
			return nil, err
		}
		if err := validateServices(fmt.Sprintf("boxes.%s", boxName), box.Services); err != nil {
			return nil, err
		}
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
	return nil
}

func validateHostPolicy(hostName string, p HostPolicy) error {
	if p.MaxCPUs != nil && *p.MaxCPUs <= 0 {
		return spec.UsageError(fmt.Sprintf("hosts.%s.policy.max_cpus must be positive", hostName), nil)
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

// validateServices enforces Layer 1 sidecar rules: literal KEY=VALUE env only (no bare workstation secrets).
func validateServices(prefix string, services map[string]ServiceSpec) error {
	for svcName, svc := range services {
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

func auditProjectAST(doc *yaml.Node) error {
	root := rootMapping(doc)
	if root == nil {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := root.Content[i+1]

		if _, forbidden := forbiddenProjectRootKeys[key]; forbidden {
			return spec.PolicyError(fmt.Sprintf("project manifest cannot define global section %q", key), nil)
		}
		if _, priv := forbiddenPrivilegeKeys[key]; priv {
			return spec.PolicyError(fmt.Sprintf("project manifest cannot set privilege escalation field %q", key), nil)
		}

		switch key {
		case "boxes":
			if err := auditBoxesAST(val, true); err != nil {
				return err
			}
		case "templates":
			if err := auditTemplatesAST(val, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func auditLocalAST(doc *yaml.Node) error {
	root := rootMapping(doc)
	if root == nil {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := root.Content[i+1]

		if _, forbidden := forbiddenProjectRootKeys[key]; forbidden {
			return spec.PolicyError(fmt.Sprintf("local manifest cannot define global section %q", key), nil)
		}
		if _, priv := forbiddenPrivilegeKeys[key]; priv {
			return spec.PolicyError(fmt.Sprintf("local manifest cannot set privilege escalation field %q", key), nil)
		}
		switch key {
		case "boxes":
			if err := auditBoxesAST(val, false); err != nil {
				return err
			}
		case "templates":
			if err := auditTemplatesAST(val, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func auditBoxesAST(boxesNode *yaml.Node, isProject bool) error {
	if boxesNode == nil || boxesNode.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(boxesNode.Content); i += 2 {
		boxName := boxesNode.Content[i].Value
		boxVal := boxesNode.Content[i+1]
		if err := auditWorkloadMapping(fmt.Sprintf("boxes.%s", boxName), boxVal, isProject); err != nil {
			return err
		}
	}
	return nil
}

func auditTemplatesAST(tmplsNode *yaml.Node, isProject bool) error {
	if tmplsNode == nil || tmplsNode.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(tmplsNode.Content); i += 2 {
		tmplName := tmplsNode.Content[i].Value
		tmplVal := tmplsNode.Content[i+1]
		if err := auditWorkloadMapping(fmt.Sprintf("templates.%s", tmplName), tmplVal, isProject); err != nil {
			return err
		}
	}
	return nil
}

func auditWorkloadMapping(prefix string, m *yaml.Node, isProject bool) error {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i].Value
		v := m.Content[i+1]

		if _, priv := forbiddenPrivilegeKeys[k]; priv {
			return spec.PolicyError(fmt.Sprintf("%s cannot set privilege escalation field %q", prefix, k), nil)
		}
		if isProject {
			switch k {
			case "host":
				return spec.PolicyError(fmt.Sprintf("project manifest %s cannot pin personal field \"host\" (use \"need\" tags or kardus.local.yml)", prefix), nil)
			case "env_file":
				return spec.PolicyError(fmt.Sprintf("project manifest %s cannot set \"env_file\" (allowed only in global config or kardus.local.yml)", prefix), nil)
			case "network":
				if err := auditProjectNetworkNode(prefix+".network", v); err != nil {
					return err
				}
			}
		}
		if k == "services" && v.Kind == yaml.MappingNode {
			for j := 0; j+1 < len(v.Content); j += 2 {
				svcName := v.Content[j].Value
				svcVal := v.Content[j+1]
				if svcVal.Kind == yaml.MappingNode {
					for s := 0; s+1 < len(svcVal.Content); s += 2 {
						sk := svcVal.Content[s].Value
						if _, priv := forbiddenPrivilegeKeys[sk]; priv {
							return spec.PolicyError(fmt.Sprintf("%s.services.%s cannot set privilege escalation field %q", prefix, svcName, sk), nil)
						}
					}
				}
			}
		}
	}
	return nil
}

func auditProjectNetworkNode(prefix string, netNode *yaml.Node) error {
	if netNode == nil || netNode.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(netNode.Content); i += 2 {
		k := netNode.Content[i].Value
		v := netNode.Content[i+1]
		if k == "block_metadata" || k == "block_private" {
			var b bool
			if err := v.Decode(&b); err == nil && !b {
				return spec.PolicyError(fmt.Sprintf("project manifest cannot disable %s.%s", prefix, k), nil)
			}
		}
	}
	return nil
}

// markPresenceFromAST records whether explicit empty list fields (need, on_create, sync.exclude)
// were written in YAML so plain-list replacement distinguishes omitted from explicitly empty [].
func markPresenceFromAST(doc *yaml.Node, boxes map[string]BoxSpec) {
	root := rootMapping(doc)
	if root == nil || len(boxes) == 0 {
		return
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "boxes" {
			continue
		}
		boxesNode := root.Content[i+1]
		if boxesNode.Kind != yaml.MappingNode {
			return
		}
		for j := 0; j+1 < len(boxesNode.Content); j += 2 {
			boxName := boxesNode.Content[j].Value
			boxNode := boxesNode.Content[j+1]
			box, ok := boxes[boxName]
			if !ok || boxNode.Kind != yaml.MappingNode {
				continue
			}
			for k := 0; k+1 < len(boxNode.Content); k += 2 {
				field := boxNode.Content[k].Value
				val := boxNode.Content[k+1]
				switch field {
				case "need":
					box.NeedSet = true
				case "on_create":
					box.OnCreateSet = true
				case "sync":
					if box.Sync != nil && val.Kind == yaml.MappingNode {
						for s := 0; s+1 < len(val.Content); s += 2 {
							if val.Content[s].Value == "exclude" {
								box.Sync.ExcludeSet = true
							}
						}
					}
				}
			}
			boxes[boxName] = box
		}
	}
}
