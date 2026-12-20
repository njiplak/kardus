package config

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/jsonschema-go/jsonschema"
	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// Run "go test ./internal/config -run 'Docs|Schema' -update" after changing fieldRules or
// the manifest structs to regenerate the docs field table and the schemas/ files.
var update = flag.Bool("update", false, "rewrite generated documentation and schema files")

const (
	configDoc   = "../../docs/03-config-kardus-yml.md"
	protocolDoc = "../../docs/04-cli-and-host-protocol.md"
	schemaDir   = "../../schemas"
)

func renderFieldTable() string {
	var b strings.Builder
	b.WriteString("| Field Path | Type | Default | Merge | Global | Project | Local | Description |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |\n")
	cell := func(s scopeRule) string {
		switch s {
		case forbidden:
			return "**No**"
		case trueOnly:
			return "**No** (`false`)"
		default:
			return "Yes"
		}
	}
	for _, r := range fieldRules {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Path, r.Type, r.Default, r.Merge, cell(r.Global), cell(r.Project), cell(r.Local), r.Description)
	}
	return b.String()
}

func TestDocsFieldTableMatchesRegistry(t *testing.T) {
	raw, err := os.ReadFile(configDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "| Field Path |")
	if start < 0 {
		t.Fatal("field reference table not found in docs/03")
	}
	end := start
	for end < len(doc) && doc[end] == '|' {
		end += strings.IndexByte(doc[end:], '\n') + 1
	}
	want := renderFieldTable()
	if got := doc[start:end]; got != want {
		if *update {
			if err := os.WriteFile(configDoc, []byte(doc[:start]+want+doc[end:]), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Fatalf("docs/03 section 6 drifted from fieldRules; run with -update (-docs +registry):\n%s", cmp.Diff(got, want))
	}
}

func TestEveryManifestFieldHasARule(t *testing.T) {
	for _, kind := range ManifestKinds {
		out, err := JSONSchema(kind)
		if err != nil {
			t.Fatal(err)
		}
		var s map[string]any
		if err := json.Unmarshal(out, &s); err != nil {
			t.Fatal(err)
		}
		var walk func(path string, node map[string]any)
		walk = func(path string, node map[string]any) {
			props, _ := node["properties"].(map[string]any)
			for name, child := range props {
				p := name
				if path != "" {
					p = path + "." + name
				}
				childMap := child.(map[string]any)
				if _, known := scopeOf(registryPath(p), sourceGlobal); !known && !strings.Contains(p, ".services.<name>.") && !strings.HasPrefix(p, "templates.<name>.extends") {
					t.Errorf("%s manifest field %q has no fieldRules entry", kind, p)
				}
				walk(p, childMap)
				if ap, ok := childMap["additionalProperties"].(map[string]any); ok {
					walk(p+".<name>", ap)
				}
			}
		}
		walk("", s)
	}
}

func backtickedNames(line string) []string {
	var names []string
	for _, m := range regexp.MustCompile("`([a-z_]+)`").FindAllStringSubmatch(line, -1) {
		if m[1] != "spec_hash" {
			names = append(names, m[1])
		}
	}
	slices.Sort(names)
	return names
}

func TestDocsSpecHashFieldsMatchRegistry(t *testing.T) {
	raw, err := os.ReadFile(protocolDoc)
	if err != nil {
		t.Fatal(err)
	}
	var included, excluded []string
	for line := range strings.Lines(string(raw)) {
		switch {
		case strings.HasPrefix(line, "- **Included in `spec_hash`:**"):
			included = backtickedNames(line)
		case strings.HasPrefix(line, "- **Excluded from `spec_hash`:**"):
			excluded = backtickedNames(line)
		}
	}
	var hashed []string
	for _, r := range fieldRules {
		if !r.Hashed {
			continue
		}
		leaf := strings.TrimPrefix(r.Path, boxPathPrefix)
		leaf, _, _ = strings.Cut(leaf, ".")
		if !slices.Contains(hashed, leaf) {
			hashed = append(hashed, leaf)
		}
	}
	slices.Sort(hashed)
	if diff := cmp.Diff(included, hashed); diff != "" {
		t.Fatalf("docs/04 section 5.2 included list drifted from Hashed rules (-docs +registry):\n%s", diff)
	}
	for _, name := range excluded {
		if r, ok := lookupRule(boxPathPrefix + name); !ok || r.Hashed {
			if name == "sync" {
				for _, r := range fieldRules {
					if strings.HasPrefix(r.Path, boxPathPrefix+"sync.") && r.Hashed {
						t.Errorf("%s is hashed but docs/04 excludes sync", r.Path)
					}
				}
				continue
			}
			t.Errorf("docs/04 excludes %q from spec_hash, but the registry hashes it or lacks it", name)
		}
	}
}

func TestDocsMCPActionTableMatchesValidator(t *testing.T) {
	raw, err := os.ReadFile(configDoc)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	inTable := false
	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "| MCP Action Name |") {
			inTable = true
			continue
		}
		if inTable {
			if !strings.HasPrefix(line, "|") {
				break
			}
			if m := regexp.MustCompile("^\\| `([a-z._]+)` \\|").FindStringSubmatch(line); m != nil {
				actions = append(actions, m[1])
			}
		}
	}
	slices.Sort(actions)
	if diff := cmp.Diff(spec.MCPActions(), actions); diff != "" {
		t.Fatalf("docs/03 section 6.3 drifted from the MCP action table (-code +docs):\n%s", diff)
	}
}

// docExamples returns the YAML examples of docs/03 keyed by manifest kind, using the
// "## 3." (global), "## 4." (project), and "## 5." (local) section headings.
func docExamples(t *testing.T) map[ManifestKind][]string {
	t.Helper()
	f, err := os.Open(configDoc)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	kinds := map[string]ManifestKind{"## 3.": KindGlobal, "## 4.": KindProject, "## 5.": KindLocal}
	out := map[ManifestKind][]string{}
	var section ManifestKind
	var block *strings.Builder
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "## "):
			section = ""
			for prefix, kind := range kinds {
				if strings.HasPrefix(line, prefix) {
					section = kind
				}
			}
		case line == "```yaml" && section != "":
			block = &strings.Builder{}
		case line == "```" && block != nil:
			out[section] = append(out[section], block.String())
			block = nil
		case block != nil:
			block.WriteString(line + "\n")
		}
	}
	for _, kind := range ManifestKinds {
		if len(out[kind]) != 1 {
			t.Fatalf("expected one %s example in docs/03, found %d", kind, len(out[kind]))
		}
	}
	return out
}

func validateAgainstSchema(t *testing.T, kind ManifestKind, doc string) {
	t.Helper()
	raw, err := JSONSchema(kind)
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	resolved, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	var instance any
	if err := yaml.Load([]byte(doc), &instance); err != nil {
		t.Fatal(err)
	}
	asJSON, err := json.Marshal(instance)
	if err != nil {
		t.Fatal(err)
	}
	instance = nil
	if err := json.Unmarshal(asJSON, &instance); err != nil {
		t.Fatal(err)
	}
	if err := resolved.Validate(instance); err != nil {
		t.Fatalf("%s example fails the generated schema: %v", kind, err)
	}
}

func TestDocsExampleManifestsParseResolveAndFitPolicies(t *testing.T) {
	examples := docExamples(t)
	for kind, docs := range examples {
		validateAgainstSchema(t, kind, docs[0])
	}
	global, err := ParseGlobalManifest([]byte(examples[KindGlobal][0]))
	if err != nil {
		t.Fatalf("global example: %v", err)
	}
	project, err := ParseProjectManifest([]byte(examples[KindProject][0]))
	if err != nil {
		t.Fatalf("project example: %v", err)
	}
	local, err := ParseLocalManifest([]byte(examples[KindLocal][0]))
	if err != nil {
		t.Fatalf("local example: %v", err)
	}
	lc := &LoadedConfig{Global: global, Project: project, Local: local, ProjectDir: "/repo", ProjectID: "github.com/ilzam/payments-api"}

	for _, name := range sortedKeys(project.Boxes) {
		box, err := lc.ResolveBox(name, false, CLIOverrides{})
		if err != nil {
			t.Fatalf("project box %q: %v", name, err)
		}
		hostName := box.Host
		if hostName == "" {
			hostName = *global.Defaults.Host
		}
		if err := ValidateAgainstHostPolicy(box, hostName, global.Hosts[hostName]); err != nil {
			t.Errorf("documented project box %q does not fit host %q policy: %v", name, hostName, err)
		}
	}
	for _, name := range sortedKeys(global.Boxes) {
		if _, err := lc.ResolveBox(name, true, CLIOverrides{}); err != nil {
			t.Errorf("global box %q: %v", name, err)
		}
	}
}

func TestSchemaFilesUpToDate(t *testing.T) {
	for _, kind := range ManifestKinds {
		want, err := JSONSchema(kind)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(schemaDir, fmt.Sprintf("kardus.%s.schema.json", kind))
		got, err := os.ReadFile(path)
		if string(got) == string(want) {
			continue
		}
		if *update {
			if err := os.MkdirAll(schemaDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		t.Errorf("%s is stale (%v); run go test ./internal/config -run Schema -update", path, err)
	}
}

func TestProjectSchemaOmitsForbiddenFields(t *testing.T) {
	raw, err := JSONSchema(KindProject)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]struct {
			AdditionalProperties struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"additionalProperties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	box := s.Properties["boxes"].AdditionalProperties.Properties
	for _, field := range []string{"host", "env_file"} {
		if _, ok := box[field]; ok {
			t.Errorf("project schema allows boxes.<name>.%s", field)
		}
	}
	for _, root := range []string{"owner", "hosts", "defaults", "mcp"} {
		if _, ok := s.Properties[root]; ok {
			t.Errorf("project schema allows %q", root)
		}
	}
	if !strings.Contains(string(box["network"]), `"const": true`) {
		t.Errorf("project schema should pin network.block_* to true: %s", box["network"])
	}
}
