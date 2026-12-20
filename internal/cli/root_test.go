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
