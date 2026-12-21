package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/xdg"
)

func TestProjectRejectsGlobalSections(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"owner", "version: 1\nowner: attacker\nboxes:\n  dev:\n    image: alpine:3.20\n"},
		{"hosts", "version: 1\nhosts:\n  evil:\n    ssh: root@1.2.3.4\n"},
		{"defaults", "version: 1\ndefaults:\n  host: evil\n"},
		{"mcp", "version: 1\nmcp:\n  allowed_hosts: [evil]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseProjectManifest([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected policy error for %s, got nil", tc.name)
			}
			if got := spec.ExitCode(err); got != spec.ExitPolicyTrust {
				t.Fatalf("exit code = %d, want %d (err: %v)", got, spec.ExitPolicyTrust, err)
			}
		})
	}
}

func TestProjectRejectsHostPinning(t *testing.T) {
	yml := `
version: 1
boxes:
  dev:
    host: hetzner-eu
    image: ghcr.io/ilzam/kardus-base:latest
`
	_, err := ParseProjectManifest([]byte(yml))
	if err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("got err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}
}

func TestProjectRejectsEnvFile(t *testing.T) {
	yml := `
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    env_file: ~/.aws/credentials
`
	_, err := ParseProjectManifest([]byte(yml))
	if err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("got err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}
}

func TestProjectRejectsDisablingMetadataOrPrivateBlocks(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			"box_block_metadata_false",
			"version: 1\nboxes:\n  dev:\n    image: alpine:3.20\n    network:\n      block_metadata: false\n",
		},
		{
			"box_block_private_false",
			"version: 1\nboxes:\n  dev:\n    image: alpine:3.20\n    network:\n      block_private: false\n",
		},
		{
			"template_block_metadata_false",
			"version: 1\ntemplates:\n  t:\n    image: alpine:3.20\n    network:\n      block_metadata: false\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseProjectManifest([]byte(tc.yaml))
			if err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
				t.Fatalf("got err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
			}
		})
	}
}

func TestProjectAndLocalRejectPrivilegeEscalationFields(t *testing.T) {
	fields := []string{
		"privileged: true",
		"cap_add: [SYS_ADMIN]",
		"mounts: ['/:/host']",
		"volumes: ['/var/run/docker.sock:/var/run/docker.sock']",
		"host_network: true",
		"pid_mode: host",
		"security_opt: ['seccomp=unconfined']",
		"devices: ['/dev/kmsg']",
	}
	for _, field := range fields {
		projYAML := "version: 1\nboxes:\n  dev:\n    image: alpine:3.20\n    " + field + "\n"
		if _, err := ParseProjectManifest([]byte(projYAML)); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
			t.Fatalf("project %q: got err=%v (code=%d), want ExitPolicyTrust", field, err, spec.ExitCode(err))
		}
		if _, err := ParseLocalManifest([]byte(projYAML)); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
			t.Fatalf("local %q: got err=%v (code=%d), want ExitPolicyTrust", field, err, spec.ExitCode(err))
		}
		svcYAML := "version: 1\nboxes:\n  dev:\n    image: alpine:3.20\n    services:\n      db:\n        image: postgres:17\n        " + field + "\n"
		if _, err := ParseProjectManifest([]byte(svcYAML)); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
			t.Fatalf("sidecar %q: got err=%v (code=%d), want ExitPolicyTrust", field, err, spec.ExitCode(err))
		}
	}
}

func TestSidecarRejectsBareEnvNames(t *testing.T) {
	bad := `
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    services:
      db:
        image: docker.io/library/postgres:17
        env:
          - AWS_SECRET_ACCESS_KEY
`
	if _, err := ParseProjectManifest([]byte(bad)); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("got err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	good := `
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    services:
      db:
        image: docker.io/library/postgres:17
        env:
          - POSTGRES_PASSWORD=dev
`
	if _, err := ParseProjectManifest([]byte(good)); err != nil {
		t.Fatalf("expected literal sidecar env to pass, got %v", err)
	}
}

func TestProjectRejectsLooseningNetworkMode(t *testing.T) {
	global, err := ParseGlobalManifest([]byte(`
version: 1
owner: ilzam
templates:
  ai:
    image: ghcr.io/ilzam/kardus-ai:latest
    network:
      mode: restricted
      allow:
        - api.anthropic.com:443
`))
	if err != nil {
		t.Fatalf("ParseGlobalManifest: %v", err)
	}

	// Loosening restricted -> bridge in ./kardus.yml must fail with exit code 3.
	projLoosen, err := ParseProjectManifest([]byte(`
version: 1
boxes:
  ai:
    template: ai
    network:
      mode: bridge
`))
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	lc := &LoadedConfig{Global: global, Project: projLoosen, ProjectDir: "/repo"}
	if _, err := lc.ResolveBox("ai", false, CLIOverrides{}); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("loosen restricted->bridge: got err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// Tightening restricted -> none in ./kardus.yml must succeed.
	projTighten, err := ParseProjectManifest([]byte(`
version: 1
boxes:
  ai:
    template: ai
    network:
      mode: none
`))
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	lc.Project = projTighten
	box, err := lc.ResolveBox("ai", false, CLIOverrides{})
	if err != nil {
		t.Fatalf("tighten restricted->none unexpected err: %v", err)
	}
	if box.Network.Mode != spec.NetworkNone {
		t.Fatalf("Network.Mode = %q, want none", box.Network.Mode)
	}

	// Local override (./kardus.local.yml) is allowed to set bridge explicitly.
	localOverride, err := ParseLocalManifest([]byte(`
version: 1
boxes:
  ai:
    network:
      mode: bridge
`))
	if err != nil {
		t.Fatalf("ParseLocalManifest: %v", err)
	}
	lc.Local = localOverride
	box, err = lc.ResolveBox("ai", false, CLIOverrides{})
	if err != nil {
		t.Fatalf("local override bridge unexpected err: %v", err)
	}
	if box.Network.Mode != spec.NetworkBridge {
		t.Fatalf("Network.Mode = %q, want bridge", box.Network.Mode)
	}
}

func TestHostPolicyCapsAndAllowedRegistries(t *testing.T) {
	global, err := ParseGlobalManifest([]byte(`
version: 1
owner: ilzam
hosts:
  vps:
    ssh: ilzam@203.0.113.10
    policy:
      max_cpus: 4
      max_memory: 8g
      max_pids: 1024
      allow_gpu: false
      allowed_registries:
        - ghcr.io
        - docker.io
`))
	if err != nil {
		t.Fatalf("ParseGlobalManifest: %v", err)
	}
	host := global.Hosts["vps"]

	makeBox := func(projYAML string) *ResolvedBox {
		t.Helper()
		pm, err := ParseProjectManifest([]byte(projYAML))
		if err != nil {
			t.Fatalf("ParseProjectManifest: %v", err)
		}
		lc := &LoadedConfig{Global: global, Project: pm, ProjectDir: "/repo"}
		box, err := lc.ResolveBox("dev", false, CLIOverrides{})
		if err != nil {
			t.Fatalf("ResolveBox: %v", err)
		}
		return box
	}

	// Combined CPUs (3 + 2 = 5 > 4) must fail with exit code 3.
	b := makeBox(`
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    cpus: 3
    memory: 4g
    services:
      db:
        image: docker.io/library/postgres:17
        cpus: 2
        memory: 2g
`)
	if err := ValidateAgainstHostPolicy(b, "vps", host); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("combined cpus check: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// Combined memory (6g + 3g = 9g > 8g) must fail with exit code 3.
	b = makeBox(`
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    cpus: 2
    memory: 6g
    services:
      db:
        image: docker.io/library/postgres:17
        cpus: 1
        memory: 3g
`)
	if err := ValidateAgainstHostPolicy(b, "vps", host); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("combined memory check: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// GPU request when allow_gpu=false must fail with exit code 3.
	b = makeBox(`
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    gpus: 1
`)
	if err := ValidateAgainstHostPolicy(b, "vps", host); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("gpu check: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// Disallowed registry on sidecar must fail with exit code 3.
	b = makeBox(`
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    services:
      db:
        image: quay.io/evil/postgres:17
`)
	if err := ValidateAgainstHostPolicy(b, "vps", host); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("sidecar registry check: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// Within all caps must pass.
	b = makeBox(`
version: 1
boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    cpus: 2
    memory: 4g
    services:
      db:
        image: docker.io/library/postgres:17
        cpus: 1
        memory: 2g
`)
	if err := ValidateAgainstHostPolicy(b, "vps", host); err != nil {
		t.Fatalf("valid box rejected by host policy: %v", err)
	}
}

func TestMCPValidationClosedActionTableAndForwardAgent(t *testing.T) {
	unknownAction := `
version: 1
mcp:
  allowed_hosts: [vps]
  allowed_actions:
    - box.list
    - box.nuke_everything
`
	if _, err := ParseGlobalManifest([]byte(unknownAction)); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("unknown MCP action: err=%v (code=%d), want ExitUsageConfig", err, spec.ExitCode(err))
	}

	fwdAgent := `
version: 1
mcp:
  forward_agent: true
`
	if _, err := ParseGlobalManifest([]byte(fwdAgent)); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("mcp.forward_agent=true: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitPolicyTrust)
	}
}

func TestTrustStoreGrowShrinkAndScriptedFailure(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ts, err := LoadTrustStore(trustPath)
	if err != nil {
		t.Fatalf("LoadTrustStore: %v", err)
	}

	initial := TrustRequirements{
		RepoPath:     repo,
		EnvNames:     []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"},
		NetworkAllow: []string{"api.anthropic.com:443", "proxy.golang.org:443"},
	}

	// Scripted mode (--json / kardus-mcp) fails immediately with exit code 3.
	if err := ts.RequireApproved(initial); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("RequireApproved unapproved: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	if err := ts.Approve(initial); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Reload from disk to verify persistence.
	ts2, err := LoadTrustStore(trustPath)
	if err != nil {
		t.Fatalf("reload LoadTrustStore: %v", err)
	}
	if err := ts2.RequireApproved(initial); err != nil {
		t.Fatalf("expected approved after reload: %v", err)
	}

	// Shrinking either set does NOT re-prompt.
	shrunk := TrustRequirements{
		RepoPath:     repo,
		EnvNames:     []string{"ANTHROPIC_API_KEY"},
		NetworkAllow: []string{"api.anthropic.com:443"},
	}
	if err := ts2.RequireApproved(shrunk); err != nil {
		t.Fatalf("shrunk trust set unexpectedly failed: %v", err)
	}

	// Growing either set after git pull MUST prompt again / fail scripted mode.
	grown := TrustRequirements{
		RepoPath:     repo,
		EnvNames:     []string{"ANTHROPIC_API_KEY", "STRIPE_KEY"},
		NetworkAllow: []string{"api.anthropic.com:443", "evil.example.com:443"},
	}
	missEnv, missAllow := ts2.Check(grown)
	if diff := cmp.Diff([]string{"STRIPE_KEY"}, missEnv); diff != "" {
		t.Fatalf("missingEnv mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"evil.example.com:443"}, missAllow); diff != "" {
		t.Fatalf("missingAllow mismatch (-want +got):\n%s", diff)
	}
	if err := ts2.RequireApproved(grown); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("grown trust set: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}
}

func TestMergePrecedenceFieldKindsAndSpecHashStability(t *testing.T) {
	global, err := ParseGlobalManifest([]byte(`
version: 1
owner: ilzam
defaults:
  host: hetzner-eu
  cpus: 2
  memory: 4g
templates:
  base:
    image: ghcr.io/ilzam/kardus-base:latest
    shell: /bin/bash
    workdir: /workspace
    ports: [3000, 5173]
    env:
      - BASE_ONLY=1
      - OVERRIDE_ME=from-base
      - DROP_ME=1
  ai:
    extends: base
    image: ghcr.io/ilzam/kardus-ai:latest
    cpus: 4
    memory: 8g
    network:
      mode: restricted
      allow:
        - api.anthropic.com:443
    env:
      - ANTHROPIC_API_KEY
      - OPENAI_API_KEY
`))
	if err != nil {
		t.Fatalf("ParseGlobalManifest: %v", err)
	}

	proj, err := ParseProjectManifest([]byte(`
version: 1
project: payments-api
boxes:
  ai:
    template: ai
    need: [high-ram]
    ports: [8080]
    ports_unset: [5173]
    env:
      - OVERRIDE_ME=from-project
      - PROJECT_SECRET
    env_unset:
      - OPENAI_API_KEY
      - DROP_ME
    network:
      mode: restricted
      allow:
        - proxy.golang.org:443
    on_create:
      - go mod download
`))
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}

	local, err := ParseLocalManifest([]byte(`
version: 1
boxes:
  ai:
    host: homelab
    env_file: .env.local
    idle_timeout: 45m
`))
	if err != nil {
		t.Fatalf("ParseLocalManifest: %v", err)
	}

	lc := &LoadedConfig{
		Global:     global,
		Project:    proj,
		Local:      local,
		ProjectDir: "/tmp/payments-api",
		ProjectID:  "github.com/ilzam/payments-api",
		getenv:     func(k string) string { return "" },
	}

	box, err := lc.ResolveBox("ai", false, CLIOverrides{})
	if err != nil {
		t.Fatalf("ResolveBox: %v", err)
	}

	if box.Host != "homelab" {
		t.Fatalf("Host = %q, want homelab", box.Host)
	}
	if box.IdleTimeout != 45*time.Minute {
		t.Fatalf("IdleTimeout = %v, want 45m", box.IdleTimeout)
	}
	// Ports merged by key with 5173 removed: [3000, 8080].
	if diff := cmp.Diff([]int{3000, 8080}, box.Ports); diff != "" {
		t.Fatalf("Ports mismatch (-want +got):\n%s", diff)
	}
	// Network allow is union of template + project.
	if diff := cmp.Diff([]string{"api.anthropic.com:443", "proxy.golang.org:443"}, box.Network.Allow); diff != "" {
		t.Fatalf("Network.Allow mismatch (-want +got):\n%s", diff)
	}
	// Project trust requirements capture project-declared bare env + network.allow only.
	if diff := cmp.Diff([]string{"PROJECT_SECRET"}, box.Trust.EnvNames); diff != "" {
		t.Fatalf("Trust.EnvNames mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"proxy.golang.org:443"}, box.Trust.NetworkAllow); diff != "" {
		t.Fatalf("Trust.NetworkAllow mismatch (-want +got):\n%s", diff)
	}
	// Keyed env merge preserved BASE_ONLY, overrode OVERRIDE_ME, dropped DROP_ME & OPENAI_API_KEY.
	envKeys := make(map[string]EnvBinding, len(box.Env))
	for _, e := range box.Env {
		envKeys[e.Key] = e
	}
	if envKeys["BASE_ONLY"].Value != "1" || envKeys["OVERRIDE_ME"].Value != "from-project" {
		t.Fatalf("unexpected env map: %+v", envKeys)
	}
	if _, ok := envKeys["DROP_ME"]; ok {
		t.Fatalf("DROP_ME was not removed by env_unset")
	}
	if _, ok := envKeys["OPENAI_API_KEY"]; ok {
		t.Fatalf("OPENAI_API_KEY was not removed by env_unset")
	}

	// Verify KARDUS_HOST and CLI --host precedence.
	lc.getenv = func(k string) string {
		if k == "KARDUS_HOST" {
			return "env-host"
		}
		return ""
	}
	boxEnvHost, err := lc.ResolveBox("ai", false, CLIOverrides{})
	if err != nil || boxEnvHost.Host != "env-host" {
		t.Fatalf("KARDUS_HOST override failed: host=%q err=%v", boxEnvHost.Host, err)
	}
	boxCLIHost, err := lc.ResolveBox("ai", false, CLIOverrides{Host: "cli-host", Env: []string{"NEW_VAR=1"}})
	if err != nil || boxCLIHost.Host != "cli-host" {
		t.Fatalf("CLI --host override failed: host=%q err=%v", boxCLIHost.Host, err)
	}

	// Editing env, idle_timeout, on_create, or sync MUST NOT change spec_hash.
	if box.SpecHash != boxCLIHost.SpecHash {
		t.Fatalf("spec_hash changed after editing env: %q vs %q", box.SpecHash, boxCLIHost.SpecHash)
	}
	sixCPUs := 6.0
	boxMoreCPUs, err := lc.ResolveBox("ai", false, CLIOverrides{CPUs: &sixCPUs})
	if err != nil {
		t.Fatalf("ResolveBox CPUs: %v", err)
	}
	if box.SpecHash == boxMoreCPUs.SpecHash {
		t.Fatalf("spec_hash did not change when CPUs changed")
	}

	// Layer 1 warning emitted when idle_timeout > 0.
	if warns := Layer1Warnings(box, global); len(warns) != 1 {
		t.Fatalf("Layer1Warnings len = %d, want 1 (%v)", len(warns), warns)
	}
}

func TestDiscoveryBoxSelectionAndGitProjectID(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(home, "work", "payments")
	sub := filepath.Join(repo, "cmd", "api")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:ilzam/payments-api.git\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(gitCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	globalPath := xdg.Resolve(home, func(string) string { return "" }).GlobalConfigFile()
	if err := os.MkdirAll(filepath.Dir(globalPath), 0o700); err != nil {
		t.Fatal(err)
	}
	globalYAML := `
version: 1
owner: ilzam
templates:
  base:
    image: ghcr.io/ilzam/kardus-base:latest
boxes:
  scratch:
    template: base
`
	if err := os.WriteFile(globalPath, []byte(globalYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	projYAML := `
version: 1
boxes:
  dev:
    template: base
  ai:
    template: base
`
	if err := os.WriteFile(filepath.Join(repo, "kardus.yml"), []byte(projYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := FileLoader{}.Load(LoadOptions{
		WorkDir: sub,
		HomeDir: home,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("FileLoader.Load: %v", err)
	}
	if loaded.ProjectID != "github.com/ilzam/payments-api" {
		t.Fatalf("ProjectID = %q, want github.com/ilzam/payments-api", loaded.ProjectID)
	}

	// Omitted box name in multi-box project selects "dev".
	b, err := loaded.ResolveBox("", false, CLIOverrides{})
	if err != nil || b.Identity.Scope != spec.ScopeProject || b.Identity.Box != "dev" {
		t.Fatalf("default project box = (%+v, %v)", b, err)
	}

	// Non-project name falls back to global boxes.
	b, err = loaded.ResolveBox("scratch", false, CLIOverrides{})
	if err != nil || b.Identity.Scope != spec.ScopeGlobal || b.Identity.Box != "scratch" {
		t.Fatalf("global fallback = (%+v, %v)", b, err)
	}

	// --global refuses project box name not in global boxes.
	if _, err := loaded.ResolveBox("dev", true, CLIOverrides{}); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("--global dev: err=%v (code=%d), want ExitUsageConfig", err, spec.ExitCode(err))
	}
}

func TestEnvFileStrictValidation(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.env")
	if err := os.WriteFile(good, []byte("FOO=bar\nAPI_KEY=secret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadEnvFile(dir, "good.env")
	if err != nil {
		t.Fatalf("LoadEnvFile(good): %v", err)
	}
	if !slices.Equal(got, []EnvBinding{
		{Key: "API_KEY", Value: "secret123", HasValue: true},
		{Key: "FOO", Value: "bar", HasValue: true},
	}) {
		t.Fatalf("unexpected bindings: %+v", got)
	}

	multiline := filepath.Join(dir, "multiline.env")
	if err := os.WriteFile(multiline, []byte("BAD=\"line1\nline2\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnvFile(dir, "multiline.env"); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("multiline env_file: err=%v (code=%d), want ExitUsageConfig", err, spec.ExitCode(err))
	}
}

func TestTemplateExtendsCycleDetection(t *testing.T) {
	global, err := ParseGlobalManifest([]byte(`
version: 1
templates:
  a:
    extends: b
    image: alpine:3.20
  b:
    extends: a
boxes:
  dev:
    template: a
`))
	if err != nil {
		t.Fatalf("ParseGlobalManifest: %v", err)
	}
	lc := &LoadedConfig{Global: global}
	if _, err := lc.ResolveBox("dev", true, CLIOverrides{}); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("cycle detection: err=%v (code=%d), want ExitUsageConfig", err, spec.ExitCode(err))
	}
}

func TestRuntimeRejectsUnimplementedDrivers(t *testing.T) {
	cases := []struct {
		name     string
		yaml     string
		wantHint string
	}{
		{
			name: "host incus",
			yaml: "version: 1\nhosts:\n  vps:\n    ssh: user@host\n    runtime: incus\n",
			wantHint: "set hosts.vps.runtime: podman",
		},
		{
			name: "host docker",
			yaml: "version: 1\nhosts:\n  vps:\n    ssh: user@host\n    runtime: docker\n",
			wantHint: "set hosts.vps.runtime: podman",
		},
		{
			name: "defaults incus",
			yaml: "version: 1\ndefaults:\n  runtime: incus\nhosts:\n  vps:\n    ssh: user@host\n",
			wantHint: "set defaults.runtime: podman",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, err := ParseGlobalManifest([]byte(tc.yaml))
			if err == nil {
				// defaults.runtime validates on ResolveBox.
				lc := &LoadedConfig{Global: g}
				g.Boxes = map[string]BoxSpec{"dev": {WorkloadSpec: WorkloadSpec{Image: strPtr("alpine:3.20")}}}
				_, err = lc.ResolveBox("dev", true, CLIOverrides{})
			}
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if spec.ExitCode(err) != spec.ExitUsageConfig {
				t.Fatalf("exit code = %d, want 2 (%v)", spec.ExitCode(err), err)
			}
			if !strings.Contains(err.Error(), "Layer 3") {
				t.Fatalf("error %q should mention Layer 3", err)
			}
			var se *spec.Error
			if !errors.As(err, &se) || se.Hint != tc.wantHint {
				t.Fatalf("hint = %q, want %q", se.Hint, tc.wantHint)
			}
		})
	}

	raw, err := JSONSchema(KindGlobal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"incus"`) || strings.Contains(string(raw), `"docker"`) {
		t.Fatalf("global JSON schema still accepts unimplemented runtimes")
	}
}

func strPtr(s string) *string { return &s }
