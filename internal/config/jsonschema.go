package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"ilzam.dev/kardus/internal/spec"
)

// ManifestKind selects one of the three manifest files.
type ManifestKind string

const (
	KindGlobal  ManifestKind = "global"
	KindProject ManifestKind = "project"
	KindLocal   ManifestKind = "local"
)

// ManifestKinds lists every manifest kind in documentation order.
var ManifestKinds = []ManifestKind{KindGlobal, KindProject, KindLocal}

const (
	namePatternJSON = `^[a-z0-9][a-z0-9-]{0,62}$`
	tagPatternJSON  = `^[a-z0-9][a-z0-9:._-]{0,62}$`
	envKeyJSON      = `^[A-Za-z_][A-Za-z0-9_]*$`
	envEntryJSON    = `^[A-Za-z_][A-Za-z0-9_]*(=[^\n\x00]*)?$`
	envLiteralJSON  = `^[A-Za-z_][A-Za-z0-9_]*=[^\n\x00]*$`
	durationJSON    = `^(0|([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$`
)

// JSONSchema returns a JSON Schema (draft 2020-12) for one manifest kind. It is derived from
// the manifest Go structs and the field registry, so editors that load it (for example through
// a "# yaml-language-server: $schema=..." comment) see the same fields, scopes, and
// descriptions that the parser enforces. Fields that a kind may not set are left out.
func JSONSchema(kind ManifestKind) ([]byte, error) {
	var root reflect.Type
	var src sourceKind
	switch kind {
	case KindGlobal:
		root, src = reflect.TypeFor[GlobalManifest](), sourceGlobal
	case KindProject:
		root, src = reflect.TypeFor[ProjectManifest](), sourceProject
	case KindLocal:
		root, src = reflect.TypeFor[LocalManifest](), sourceLocal
	default:
		return nil, spec.UsageError(fmt.Sprintf("unknown manifest kind %q (expected global, project, or local)", kind), nil)
	}
	g := schemaGen{src: src}
	s := g.typeSchema(root, "")
	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["title"] = fmt.Sprintf("Kardus %s manifest", kind)
	s["description"] = fmt.Sprintf("Schema for the Kardus %s manifest (docs/03-config-kardus-yml.md). Generated from the Go config types.", kind)
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

type schemaGen struct {
	src sourceKind
}

type schema = map[string]any

// typeSchema builds the schema for t found at the dotted registry path.
func (g schemaGen) typeSchema(t reflect.Type, path string) schema {
	switch t {
	case reflect.TypeFor[GPURequest]():
		return schema{"anyOf": []schema{
			{"type": "integer", "minimum": 0},
			{"type": "string", "pattern": `^(all|[0-9]+)$`},
		}}
	case reflect.TypeFor[DurationString]():
		return schema{"anyOf": []schema{
			{"type": "integer", "const": 0},
			{"type": "string", "pattern": durationJSON},
		}}
	}

	switch t.Kind() {
	case reflect.Pointer:
		return g.typeSchema(t.Elem(), path)
	case reflect.String:
		return schema{"type": "string"}
	case reflect.Bool:
		return schema{"type": "boolean"}
	case reflect.Int, reflect.Int64:
		return schema{"type": "integer"}
	case reflect.Float64:
		return schema{"type": "number"}
	case reflect.Slice:
		return schema{"type": "array", "items": g.typeSchema(t.Elem(), path+"[]")}
	case reflect.Map:
		return schema{
			"type":                 "object",
			"propertyNames":        schema{"pattern": namePatternJSON},
			"additionalProperties": g.typeSchema(t.Elem(), path+".<name>"),
		}
	case reflect.Struct:
		props := schema{}
		g.addStructFields(t, path, props)
		return schema{"type": "object", "properties": props, "additionalProperties": false}
	}
	panic(fmt.Sprintf("config: no JSON Schema mapping for %s at %q", t, path))
}

func (g schemaGen) addStructFields(t reflect.Type, path string, props schema) {
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		if opts == "inline" {
			g.addStructFields(f.Type, path, props)
			continue
		}
		fieldPath := name
		if path != "" {
			fieldPath = path + "." + name
		}
		rulePath := registryPath(fieldPath)
		scope, _ := scopeOf(rulePath, g.src)
		if scope == forbidden {
			continue
		}
		s := g.typeSchema(f.Type, fieldPath)
		if scope == trueOnly {
			s = schema{"const": true}
		}
		constrain(fieldPath, s)
		if r, ok := lookupRule(rulePath); ok {
			s["description"] = stripMarkdown(r.Description)
			if r.Path == rulePath && strings.HasPrefix(r.Default, "`") {
				s["description"] = fmt.Sprintf("%s Default: %s.", s["description"], stripMarkdown(r.Default))
			}
		}
		props[name] = s
	}
}

// registryPath maps a schema path to the field registry path that documents it.
// Template and defaults fields share the box field rules.
func registryPath(p string) string {
	for _, prefix := range []string{"templates.<name>.", "defaults."} {
		if rest, ok := strings.CutPrefix(p, prefix); ok && rest != "" {
			if _, known := scopeOf(boxPathPrefix+rest, sourceGlobal); known {
				return boxPathPrefix + rest
			}
		}
	}
	return p
}

// constrain adds value rules that the Go types alone cannot express.
func constrain(path string, s schema) {
	leaf := path[strings.LastIndexByte(path, '.')+1:]
	inService := strings.Contains(path, ".services.")
	setItems := func(extra schema) {
		if items, ok := s["items"].(schema); ok {
			for k, v := range extra {
				items[k] = v
			}
		}
	}
	switch leaf {
	case "version":
		s["enum"] = []int{1}
	case "owner", "host", "template", "extends", "project":
		if s["type"] == "string" {
			s["pattern"] = namePatternJSON
		}
	case "cpus", "max_cpus":
		s["exclusiveMinimum"] = 0
	case "pids_limit", "max_pids":
		s["minimum"] = 1
	case "ports", "ports_unset":
		setItems(schema{"minimum": 1, "maximum": 65535})
	case "mode":
		if strings.HasSuffix(path, "network.mode") {
			s["enum"] = []string{spec.NetworkBridge, spec.NetworkRestricted, spec.NetworkNone}
		} else if strings.HasSuffix(path, "sync.mode") {
			s["enum"] = []string{"git", "manual", "push-on-up"}
		}
	case "runtime":
		s["enum"] = []string{"podman", "incus", "docker"}
	case "env":
		if inService {
			setItems(schema{"pattern": envLiteralJSON})
		} else {
			setItems(schema{"pattern": envEntryJSON})
		}
	case "env_unset":
		setItems(schema{"pattern": envKeyJSON})
	case "need", "tags":
		setItems(schema{"pattern": tagPatternJSON})
	case "allowed_hosts":
		setItems(schema{"pattern": namePatternJSON})
	case "allowed_actions":
		setItems(schema{"enum": spec.MCPActions()})
	case "forward_agent":
		if strings.HasPrefix(path, "mcp.") {
			s["const"] = false
		}
	case "shell", "workdir":
		s["pattern"] = `^/`
	}
}

func stripMarkdown(s string) string {
	return strings.NewReplacer("`", "", "**", "").Replace(s)
}
