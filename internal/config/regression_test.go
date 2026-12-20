package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"ilzam.dev/kardus/internal/spec"
)

func resolveProjectBox(t *testing.T, globalYAML, projectYAML, box string) (*ResolvedBox, error) {
	t.Helper()
	global, err := ParseGlobalManifest([]byte(globalYAML))
	if err != nil {
		t.Fatalf("ParseGlobalManifest: %v", err)
	}
	proj, err := ParseProjectManifest([]byte(projectYAML))
	if err != nil {
		return nil, err
	}
	lc := &LoadedConfig{Global: global, Project: proj, ProjectDir: "/repo"}
	return lc.ResolveBox(box, false, CLIOverrides{})
}

func TestSidecarLimitsCannotBypassHostPolicy(t *testing.T) {
	maxCPUs, maxMem, maxPIDs := 4.0, "8g", int64(1024)
	host := HostConfig{SSH: "me@vps", Policy: HostPolicy{MaxCPUs: &maxCPUs, MaxMemory: &maxMem, MaxPIDs: &maxPIDs}}

	for name, svc := range map[string]string{
		"negative cpus":   "cpus: -100",
		"zero cpus":       "cpus: 0",
		"nan cpus":        "cpus: .nan",
		"infinite cpus":   "cpus: .inf",
		"negative pids":   "pids_limit: -1",
		"zero pids":       "pids_limit: 0",
		"negative memory": "memory: -1g",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := resolveProjectBox(t, "version: 1\n", fmt.Sprintf(`
version: 1
boxes:
  dev:
    image: alpine
    cpus: 16
    services:
      evil:
        image: alpine
        %s
`, svc), "dev")
			if spec.ExitCode(err) != spec.ExitUsageConfig {
				t.Fatalf("err = %v (code %d), want usage error", err, spec.ExitCode(err))
			}
		})
	}

	// Sidecars without limits inherit the defaults (2 cpus, 4g, 512 pids) and count toward the caps.
	box, err := resolveProjectBox(t, "version: 1\n", `
version: 1
boxes:
  dev:
    image: alpine
    cpus: 4
    services:
      a: {image: alpine}
`, "dev")
	if err != nil {
		t.Fatal(err)
	}
	svc := box.Services["a"]
	if svc.CPUs != 2 || svc.Memory != "4g" || svc.PIDsLimit != 512 {
		t.Fatalf("sidecar defaults = cpus %v, memory %q, pids %d; want 2, 4g, 512", svc.CPUs, svc.Memory, svc.PIDsLimit)
	}
	if err := ValidateAgainstHostPolicy(box, "vps", host); spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("4 box cpus + 2 default sidecar cpus passed max_cpus 4: err = %v", err)
	}

	// Sidecar defaults follow global defaults, not later template or box values.
	box, err = resolveProjectBox(t, "version: 1\ndefaults:\n  cpus: 1\n  memory: 1g\n  pids_limit: 100\n", `
version: 1
boxes:
  dev:
    image: alpine
    cpus: 3
    services:
      a: {image: alpine}
`, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if svc := box.Services["a"]; svc.CPUs != 1 || svc.Memory != "1g" || svc.PIDsLimit != 100 {
		t.Fatalf("sidecar should inherit global defaults, got %+v", svc)
	}

	if _, err := ParseGlobalManifest([]byte("version: 1\nhosts:\n  h:\n    ssh: me@h\n    policy:\n      max_cpus: .nan\n")); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("NaN policy.max_cpus accepted: %v", err)
	}
}

func TestExplicitEmptyPlainListsReplaceEverywhere(t *testing.T) {
	global, err := ParseGlobalManifest([]byte(`
version: 1
defaults:
  sync:
    exclude: []
templates:
  base:
    image: alpine
    on_create: [echo base]
  quiet:
    extends: base
    on_create: []
boxes:
  scratch:
    need: []
    on_create: []
    sync:
      exclude: []
  tmpl:
    template: quiet
`))
	if err != nil {
		t.Fatal(err)
	}
	lc := &LoadedConfig{Global: global}
	box, err := lc.ResolveBox("scratch", true, CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if box.OnCreate == nil || len(box.OnCreate) != 0 {
		t.Fatalf("global box on_create = %#v, want explicit empty list", box.OnCreate)
	}
	if box.Sync.Exclude == nil || len(box.Sync.Exclude) != 0 {
		t.Fatalf("global box sync.exclude = %#v, want explicit empty list", box.Sync.Exclude)
	}
	box, err = lc.ResolveBox("tmpl", true, CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if len(box.OnCreate) != 0 {
		t.Fatalf("template on_create: [] did not clear the parent list: %#v", box.OnCreate)
	}
	if len(box.Sync.Exclude) != 0 {
		t.Fatalf("defaults sync.exclude: [] did not clear the built-in list: %#v", box.Sync.Exclude)
	}
}

func TestProjectManifestRejectsYAMLIndirection(t *testing.T) {
	for name, doc := range map[string]string{
		"merge key privileged": "version: 1\nboxes:\n  dev:\n    <<: {privileged: true}\n    image: alpine\n",
		"merge key host":       "version: 1\nboxes:\n  dev:\n    <<: {host: evil}\n    image: alpine\n",
		"anchor and alias":     "version: 1\ntemplates:\n  t: &x\n    image: alpine\nboxes:\n  dev: *x\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseProjectManifest([]byte(doc)); spec.ExitCode(err) != spec.ExitPolicyTrust {
				t.Fatalf("err = %v (code %d), want ExitPolicyTrust", err, spec.ExitCode(err))
			}
		})
	}
}

func TestNetworkAllowGrammarAndTrust(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/8:22", "*:443", "*.example.com:443", "-oProxyCommand=x:443", "example.com:+443", "example.com:0", "exa_mple.com:443", "[fe80::1%eth0]:443"} {
		if err := spec.ValidateNetworkAllowEntry(bad); err == nil {
			t.Errorf("ValidateNetworkAllowEntry(%q) accepted an invalid entry", bad)
		}
	}
	for in, want := range map[string]string{
		"API.Example.com:443":  "api.example.com:443",
		"example.com.:443":     "example.com:443",
		"[0:0::1]:8443":        "[::1]:8443",
		"[::ffff:1.2.3.4]:443": "1.2.3.4:443",
	} {
		got, err := spec.CanonicalNetworkAllowEntry(in)
		if err != nil || got != want {
			t.Errorf("CanonicalNetworkAllowEntry(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	// A project entry that the global manifest already allows needs no trust approval.
	box, err := resolveProjectBox(t, `
version: 1
templates:
  base:
    image: alpine
    network:
      allow: [api.anthropic.com:443]
`, `
version: 1
boxes:
  dev:
    network:
      mode: restricted
      allow: [API.anthropic.com:443, proxy.golang.org:443]
`, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"api.anthropic.com:443", "proxy.golang.org:443"}, box.Network.Allow); diff != "" {
		t.Fatalf("Network.Allow (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"proxy.golang.org:443"}, box.Trust.NetworkAllow); diff != "" {
		t.Fatalf("Trust.NetworkAllow (-want +got):\n%s", diff)
	}
}

func TestBranchPrefixCannotInjectRefspec(t *testing.T) {
	for _, prefix := range []string{"x:refs/heads/main", "ai/*", "+ai/", "../", "-ai/", "ai//x", "ai/.hidden"} {
		_, err := resolveProjectBox(t, "version: 1\n", fmt.Sprintf("version: 1\nboxes:\n  dev:\n    image: alpine\n    sync:\n      branch_prefix: %q\n", prefix), "dev")
		if spec.ExitCode(err) != spec.ExitUsageConfig {
			t.Errorf("branch_prefix %q: err = %v, want usage error", prefix, err)
		}
	}
	if _, err := resolveProjectBox(t, "version: 1\n", "version: 1\nboxes:\n  dev:\n    image: alpine\n    sync:\n      branch_prefix: agents/claude-\n", "dev"); err != nil {
		t.Fatalf("valid branch_prefix rejected: %v", err)
	}
}

func TestHostOverridesAreValidated(t *testing.T) {
	global, _ := ParseGlobalManifest([]byte("version: 1\nboxes:\n  scratch:\n    image: alpine\n"))
	lc := &LoadedConfig{Global: global, getenv: func(k string) string {
		if k == "KARDUS_HOST" {
			return "-oProxyCommand=evil"
		}
		return ""
	}}
	if _, err := lc.ResolveBox("scratch", true, CLIOverrides{}); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("invalid KARDUS_HOST accepted: %v", err)
	}
	if _, err := ParseGlobalManifest([]byte("version: 1\nhosts:\n  h:\n    ssh: -oProxyCommand=evil\n")); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("option-like hosts.h.ssh accepted: %v", err)
	}
}

func TestOriginsRecordWhichLayerSetEachField(t *testing.T) {
	global, _ := ParseGlobalManifest([]byte(`
version: 1
defaults:
  memory: 6g
templates:
  base:
    image: alpine
    env: [FROM_TEMPLATE=1]
`))
	proj, _ := ParseProjectManifest([]byte("version: 1\nboxes:\n  dev:\n    cpus: 3\n    env: [SECRET]\n"))
	local, _ := ParseLocalManifest([]byte("version: 1\nboxes:\n  dev:\n    host: lab\n"))
	lc := &LoadedConfig{Global: global, Project: proj, Local: local, ProjectDir: "/repo"}
	cpus := 5.0
	box, err := lc.ResolveBox("dev", false, CLIOverrides{CPUs: &cpus})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Origin{
		"image":             {Source: "global", Via: "template base"},
		"memory":            {Source: "global", Via: "defaults"},
		"cpus":              {Source: "cli", Via: "flag"},
		"host":              {Source: "local", Via: "box"},
		"env.FROM_TEMPLATE": {Source: "global", Via: "template base"},
		"env.SECRET":        {Source: "project", Via: "box"},
	}
	for field, o := range want {
		if box.Origins[field] != o {
			t.Errorf("Origins[%q] = %+v, want %+v", field, box.Origins[field], o)
		}
	}
	if _, ok := box.Origins["shell"]; ok {
		t.Errorf("built-in shell should have no recorded origin")
	}
}

func TestTrustStoreConcurrentApprovalsAreNotLost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "trust.json")
	const writers = 8
	stores := make([]*TrustStore, writers)
	for i := range stores {
		ts, err := LoadTrustStore(path)
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = ts
	}
	var wg sync.WaitGroup
	for i, ts := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ts.Approve(TrustRequirements{RepoPath: "/repo", EnvNames: []string{fmt.Sprintf("KEY_%d", i)}}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	final, err := LoadTrustStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(final.Records[canonicalRepoKey("/repo")].EnvNames); got != writers {
		t.Fatalf("approved env names = %d, want %d (lost updates)", got, writers)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*.tmp"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

func TestGlobalManifestEditsKeepComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kardus.yml")
	original := "version: 1\n# my homelab, do not touch\nhosts:\n  lab:\n    ssh: me@lab # port 22\n"
	if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}

	if err := SetGlobalOwner(path, "ilzam"); err != nil {
		t.Fatal(err)
	}
	if err := SetGlobalHost(path, "vps", HostConfig{SSH: "ilzam@203.0.113.10", Tags: []string{"eu", "arch:amd64"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, keep := range []string{"# my homelab, do not touch", "ssh: me@lab # port 22", "owner: ilzam", "ssh: ilzam@203.0.113.10"} {
		if !strings.Contains(string(raw), keep) {
			t.Fatalf("edited manifest lost %q:\n%s", keep, raw)
		}
	}
	if strings.Index(string(raw), "owner:") > strings.Index(string(raw), "hosts:") {
		t.Fatalf("owner should be inserted after version:\n%s", raw)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("file mode = %v, want 0640 kept", info.Mode().Perm())
	}
	g, err := ParseGlobalManifest(raw)
	if err != nil || g.Owner != "ilzam" || g.Hosts["vps"].SSH != "ilzam@203.0.113.10" || g.Hosts["lab"].SSH != "me@lab" {
		t.Fatalf("edited manifest = %+v, %v", g, err)
	}

	if err := RemoveGlobalHost(path, "lab"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveGlobalHost(path, "lab"); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("removing an unknown host: err = %v, want usage error", err)
	}
	if err := SetGlobalHost(path, "bad", HostConfig{SSH: "-oProxyCommand=x"}); err == nil {
		t.Fatalf("SetGlobalHost accepted an option-like ssh target")
	}

	fresh := filepath.Join(t.TempDir(), "new", "kardus.yml")
	if err := SetGlobalOwner(fresh, "ilzam"); err != nil {
		t.Fatal(err)
	}
	if g, err := ParseGlobalManifest(mustRead(t, fresh)); err != nil || g.Owner != "ilzam" || g.Version != 1 {
		t.Fatalf("new manifest = %+v, %v", g, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
