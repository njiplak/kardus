package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/spec"
)

func TestVersionCommandJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{"version", "--json"}, IO{
		In:  strings.NewReader(""),
		Out: &out,
		Err: &errBuf,
	})
	if code != spec.ExitOK {
		t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if payload["protocol_min"] != float64(1) || payload["label_schema"] != float64(1) {
		t.Fatalf("unexpected version payload: %+v", payload)
	}
}

func TestInitCommandCreatesGlobalOwnerAndStarterManifest(t *testing.T) {
	dir := t.TempDir()
	globalCfg := filepath.Join(dir, "config", "kardus.yml")
	projFile := filepath.Join(dir, "repo", "kardus.yml")
	if err := os.MkdirAll(filepath.Dir(projFile), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{
		"--config", globalCfg,
		"--file", projFile,
		"--json",
		"init", "--owner", "ilzam",
	}, IO{
		In:  strings.NewReader(""),
		Out: &out,
		Err: &errBuf,
	})
	if code != spec.ExitOK {
		t.Fatalf("init code = %d, stderr = %s", code, errBuf.String())
	}

	// Verify both generated manifests parse cleanly under strict parsers.
	gRaw, err := os.ReadFile(globalCfg)
	if err != nil {
		t.Fatalf("read global config: %v", err)
	}
	g, err := config.ParseGlobalManifest(gRaw)
	if err != nil || g.Owner != "ilzam" {
		t.Fatalf("parsed global = (%+v, %v)", g, err)
	}

	pRaw, err := os.ReadFile(projFile)
	if err != nil {
		t.Fatalf("read project file: %v", err)
	}
	p, err := config.ParseProjectManifest(pRaw)
	if err != nil || p.Boxes["dev"].Image == nil {
		t.Fatalf("parsed project = (%+v, %v)", p, err)
	}
}

func TestUnknownFlagExitsWithCode2(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{"--nonexistent-flag", "--json"}, IO{
		In:  strings.NewReader(""),
		Out: &out,
		Err: &errBuf,
	})
	if code != spec.ExitUsageConfig {
		t.Fatalf("unknown flag exit code = %d, want %d", code, spec.ExitUsageConfig)
	}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), args, IO{In: strings.NewReader(""), Out: &out, Err: &errBuf})
	return code, out.String(), errBuf.String()
}

func TestExitCodesSeparateUsageFromRuntimeErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "g.yml")
	if err := os.WriteFile(cfg, []byte("version: 1\nowner: me\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A filesystem failure inside a command is a general error (1), not a usage error (2).
	code, _, stderr := runCLI(t, "init", "--config", cfg, "--file", filepath.Join(dir, "missing", "kardus.yml"))
	if code != spec.ExitGeneral {
		t.Fatalf("write failure exit = %d, want %d (stderr %q)", code, spec.ExitGeneral, stderr)
	}

	if code, _, _ := runCLI(t, "no-such-command"); code != spec.ExitUsageConfig {
		t.Fatalf("unknown command exit = %d, want %d", code, spec.ExitUsageConfig)
	}
	if code, _, _ := runCLI(t, "init", "extra-arg"); code != spec.ExitUsageConfig {
		t.Fatalf("bad argument exit = %d, want %d", code, spec.ExitUsageConfig)
	}

	_, _, stderr = runCLI(t, "--json", "init", "--config", cfg, "--file", filepath.Join(dir, "missing", "kardus.yml"))
	var payload struct {
		Error spec.Error `json:"error"`
	}
	if err := json.Unmarshal([]byte(stderr), &payload); err != nil || payload.Error.Code != spec.ExitGeneral || payload.Error.Category != "general" {
		t.Fatalf("--json error payload = %q (%v), want code 1 category general", stderr, err)
	}
}

func TestInitKeepsGlobalCommentsAndFailsWithoutSideEffects(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "g.yml")
	original := "version: 1\n# my homelab, do not touch\nhosts:\n  lab:\n    ssh: me@lab # port 22\n"
	if err := os.WriteFile(cfg, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	// An existing ./kardus.yml must stop init before the global manifest changes.
	proj := filepath.Join(dir, "kardus.yml")
	if err := os.WriteFile(proj, []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "init", "--owner", "me", "--config", cfg, "--file", proj); code != spec.ExitUsageConfig {
		t.Fatalf("init over existing file exit = %d, want %d", code, spec.ExitUsageConfig)
	}
	if raw, _ := os.ReadFile(cfg); string(raw) != original {
		t.Fatalf("failed init changed the global manifest:\n%s", raw)
	}

	// A successful init adds owner without dropping comments.
	if err := os.Remove(proj); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "init", "--owner", "me", "--config", cfg, "--file", proj); code != spec.ExitOK {
		t.Fatalf("init exit = %d: %s", code, stderr)
	}
	raw, _ := os.ReadFile(cfg)
	for _, keep := range []string{"# my homelab, do not touch", "# port 22", "owner: me"} {
		if !strings.Contains(string(raw), keep) {
			t.Fatalf("global manifest after init lost %q:\n%s", keep, raw)
		}
	}
}

func TestConfigExplainAndSchema(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	cfg := filepath.Join(dir, "g.yml")
	proj := filepath.Join(dir, "repo", "kardus.yml")
	if err := os.MkdirAll(filepath.Dir(proj), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("version: 1\nowner: me\ntemplates:\n  base:\n    image: alpine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proj, []byte("version: 1\nboxes:\n  dev:\n    cpus: 3\n    env: [API_TOKEN, MODE=dev]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "--json", "--config", cfg, "--file", proj, "config", "explain", "dev")
	if code != spec.ExitOK {
		t.Fatalf("explain exit %d: %s", code, stderr)
	}
	var out struct {
		Fields []config.ExplainedField `json:"fields"`
		Trust  struct {
			Unapproved []string `json:"unapproved_env_names"`
		} `json:"trust"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	byField := map[string]config.ExplainedField{}
	for _, f := range out.Fields {
		byField[f.Field] = f
	}
	if f := byField["cpus"]; f.Value != "3" || f.Source != "project" || !f.RecreatesContainer {
		t.Fatalf("cpus explained as %+v", f)
	}
	if f := byField["image"]; f.Source != "global" || f.Via != "template base" {
		t.Fatalf("image explained as %+v", f)
	}
	if v := byField["env.MODE"].Value; v == "" || strings.Contains(v, "dev") {
		t.Fatalf("literal env value leaked in explain output: %+v", byField["env.MODE"])
	}
	if len(out.Trust.Unapproved) != 1 || out.Trust.Unapproved[0] != "API_TOKEN" {
		t.Fatalf("unapproved env = %v, want [API_TOKEN]", out.Trust.Unapproved)
	}

	code, stdout, _ = runCLI(t, "config", "schema", "local")
	if code != spec.ExitOK || !strings.Contains(stdout, `"title": "Kardus local manifest"`) {
		t.Fatalf("schema exit %d output %.200s", code, stdout)
	}
	if code, _, _ := runCLI(t, "config", "schema", "bogus"); code != spec.ExitUsageConfig {
		t.Fatalf("unknown schema kind exit = %d, want %d", code, spec.ExitUsageConfig)
	}
}
