package config

import (
	"bytes"
	"fmt"
	"os"
	"slices"

	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// SetGlobalOwner writes owner into the global manifest at path, creating the file if needed.
func SetGlobalOwner(path, owner string) error {
	if err := spec.ValidateName("owner", owner); err != nil {
		return err
	}
	return editGlobalManifest(path, func(root *yaml.Node) error {
		setMapValue(root, "owner", stringNode(owner), "version")
		return nil
	})
}

// SetGlobalHost adds or replaces hosts.<name> in the global manifest at path.
func SetGlobalHost(path, name string, hc HostConfig) error {
	if err := validateHost(name, hc); err != nil {
		return err
	}
	var value yaml.Node
	if err := value.Encode(hc); err != nil {
		return fmt.Errorf("encode host %q: %w", name, err)
	}
	return editGlobalManifest(path, func(root *yaml.Node) error {
		hosts := mapValue(root, "hosts")
		if hosts == nil || hosts.Kind != yaml.MappingNode {
			hosts = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(root, "hosts", hosts, "")
		}
		setMapValue(hosts, name, &value, "")
		return nil
	})
}

// RemoveGlobalHost deletes hosts.<name> from the global manifest at path.
func RemoveGlobalHost(path, name string) error {
	if err := spec.ValidateName("host", name); err != nil {
		return err
	}
	return editGlobalManifest(path, func(root *yaml.Node) error {
		hosts := mapValue(root, "hosts")
		if hosts == nil || !deleteMapKey(hosts, name) {
			return spec.UsageError(fmt.Sprintf("unknown host %q", name), nil)
		}
		if len(hosts.Content) == 0 {
			deleteMapKey(root, "hosts")
		}
		return nil
	})
}

// editGlobalManifest applies edit to the YAML node tree of the global manifest at path.
// Editing the node tree (instead of re-encoding GlobalManifest) keeps comments, key order,
// and the formatting of untouched keys. The file is locked for the whole read-modify-write
// cycle, the result must pass ParseGlobalManifest, and it replaces the file atomically.
func editGlobalManifest(path string, edit func(root *yaml.Node) error) error {
	return withFileLock(path, func() error {
		perm := os.FileMode(0o600)
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			if info, statErr := os.Stat(path); statErr == nil {
				perm = info.Mode().Perm()
			}
		case isNotExist(err):
			data = nil
		default:
			return spec.UsageError(fmt.Sprintf("read global manifest %s", path), err)
		}
		if _, err := ParseGlobalManifest(data); err != nil {
			return err
		}

		var doc yaml.Node
		if len(bytes.TrimSpace(data)) > 0 {
			if err := yaml.Load(data, &doc); err != nil {
				return spec.UsageError("invalid global manifest YAML", err)
			}
		}
		root := rootMapping(&doc)
		if root == nil {
			root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(root, "version", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"}, "")
			doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		}
		if err := edit(root); err != nil {
			return err
		}

		out, err := yaml.Dump(&doc, yaml.WithIndent(2))
		if err != nil {
			return fmt.Errorf("encode global manifest: %w", err)
		}
		if _, err := ParseGlobalManifest(out); err != nil {
			return err
		}
		return writeFileAtomic(path, out, perm)
	})
}

func stringNode(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

// mapValue returns the value node for key in mapping m, or nil.
func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setMapValue replaces the value for key in mapping m, keeping the comments around the
// old value. A new key goes right after the key named after (or at the end when after
// is empty or missing).
func setMapValue(m *yaml.Node, key string, val *yaml.Node, after string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			old := m.Content[i+1]
			if val.LineComment == "" {
				val.LineComment = old.LineComment
			}
			if val.HeadComment == "" {
				val.HeadComment = old.HeadComment
			}
			if val.FootComment == "" {
				val.FootComment = old.FootComment
			}
			m.Content[i+1] = val
			return
		}
	}
	pair := []*yaml.Node{stringNode(key), val}
	if after != "" {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == after {
				m.Content = slices.Insert(m.Content, i+2, pair...)
				return
			}
		}
	}
	m.Content = append(m.Content, pair...)
}

// deleteMapKey removes key from mapping m and reports whether it was present.
func deleteMapKey(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}
