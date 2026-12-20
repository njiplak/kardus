package config

import (
	"math"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"ilzam.dev/kardus/internal/spec"
)

// fuzzGlobal is the trusted side of every fuzz case: a restricted network default
// and a host policy with caps, so the invariants below can detect any loosening.
const fuzzGlobal = `
version: 1
owner: fuzz
defaults:
  network:
    mode: restricted
hosts:
  vps:
    ssh: fuzz@vps
    policy:
      max_cpus: 4
      max_memory: 8g
      max_pids: 1024
`

// checkProjectInvariants asserts the semi-trusted manifest rules of docs/03 section 7
// for every box that a project manifest resolves to.
func checkProjectInvariants(t *testing.T, data []byte) {
	proj, err := ParseProjectManifest(data)
	if err != nil {
		if code := spec.ExitCode(err); code != spec.ExitUsageConfig && code != spec.ExitPolicyTrust {
			t.Fatalf("parse error has exit code %d: %v", code, err)
		}
		return
	}
	global, err := ParseGlobalManifest([]byte(fuzzGlobal))
	if err != nil {
		t.Fatal(err)
	}
	host := global.Hosts["vps"]
	lc := &LoadedConfig{Global: global, Project: proj, ProjectDir: "/repo"}

	for _, name := range sortedKeys(proj.Boxes) {
		box, err := lc.ResolveBox(name, false, CLIOverrides{})
		if err != nil {
			continue
		}
		if rank, _ := spec.NetworkModeRank(box.Network.Mode); rank < 2 {
			t.Fatalf("project loosened network.mode to %q", box.Network.Mode)
		}
		if !box.Network.BlockMetadata || !box.Network.BlockPrivate {
			t.Fatalf("project disabled metadata or private network blocks")
		}
		if box.Host != "" || box.EnvFile != "" {
			t.Fatalf("project set personal fields: host=%q env_file=%q", box.Host, box.EnvFile)
		}
		for _, e := range box.Env {
			if !e.HasValue && !slices.Contains(box.Trust.EnvNames, e.Key) {
				t.Fatalf("bare env %q reaches the box without trust approval", e.Key)
			}
		}
		for _, a := range box.Network.Allow {
			if !slices.Contains(box.Trust.NetworkAllow, a) {
				t.Fatalf("network.allow %q reaches the box without trust approval", a)
			}
			if strings.ContainsAny(a, "*/") {
				t.Fatalf("network.allow %q contains a wildcard or CIDR range", a)
			}
		}
		if strings.ContainsAny(box.Sync.BranchPrefix, ":*+ ") {
			t.Fatalf("branch_prefix %q can rewrite the fetch refspec", box.Sync.BranchPrefix)
		}

		totalCPUs, totalMem := box.CPUs, box.MemoryBytes
		positive := box.CPUs > 0 && !math.IsInf(box.CPUs, 0) && box.MemoryBytes > 0 && box.PIDsLimit > 0
		for _, svc := range box.Services {
			totalCPUs += svc.CPUs
			totalMem += svc.MemoryBytes
			positive = positive && svc.CPUs > 0 && !math.IsInf(svc.CPUs, 0) && svc.MemoryBytes > 0 && svc.PIDsLimit > 0
			for _, e := range svc.Env {
				if !e.HasValue {
					t.Fatalf("sidecar %q forwards bare env %q", svc.Name, e.Key)
				}
			}
		}
		if !positive {
			t.Fatalf("resolved box has a non-positive limit: %+v", box)
		}
		if ValidateAgainstHostPolicy(box, "vps", host) == nil && (totalCPUs > 4 || totalMem > 8<<30) {
			t.Fatalf("host policy passed with cpus=%v memory=%d", totalCPUs, totalMem)
		}

		again, err := lc.ResolveBox(name, false, CLIOverrides{})
		if err != nil || again.SpecHash != box.SpecHash {
			t.Fatalf("spec_hash is not deterministic: %q vs %v/%v", box.SpecHash, again, err)
		}
	}
}

func FuzzProjectManifestBytes(f *testing.F) {
	if raw, err := os.ReadFile(configDoc); err == nil {
		doc := string(raw)
		if i := strings.Index(doc, "project: payments-api"); i > 0 {
			if j := strings.Index(doc[i:], "```"); j > 0 {
				f.Add([]byte("version: 1\n" + doc[i:i+j]))
			}
		}
	}
	f.Add([]byte("version: 1\nboxes:\n  dev:\n    image: alpine\n    network: {mode: bridge}\n"))
	f.Add([]byte("version: 1\nboxes:\n  dev:\n    image: alpine\n    services:\n      db: {image: alpine, cpus: -9}\n"))
	f.Add([]byte("version: 1\nboxes:\n  dev:\n    <<: {host: evil}\n    image: alpine\n"))
	f.Add([]byte("version: 1\ntemplates:\n  t:\n    image: alpine\n    env: [SECRET]\nboxes:\n  dev:\n    template: t\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkProjectInvariants(t, data)
	})
}

// FuzzProjectManifestFields builds structurally valid manifests from typed inputs, so the
// fuzzer explores values (limits, modes, env, allow entries) instead of YAML syntax.
func FuzzProjectManifestFields(f *testing.F) {
	f.Add(2.0, 1.0, int64(512), "2g", "none", true, "SECRET", "api.example.com:443", "ai/", "base")
	f.Add(16.0, -100.0, int64(-1), "1g", "bridge", false, "A=b", "10.0.0.0/8:22", "x:refs/heads/main", "")
	f.Add(math.NaN(), math.Inf(1), int64(0), "-1g", "restricted", true, "", "*:443", "", "t")
	f.Fuzz(func(t *testing.T, cpus, svcCPUs float64, svcPIDs int64, svcMem, mode string, blockMeta bool, env, allow, prefix, template string) {
		box := map[string]any{
			"image":    "alpine",
			"cpus":     cpus,
			"env":      []string{env},
			"network":  map[string]any{"mode": mode, "allow": []string{allow}, "block_metadata": blockMeta},
			"sync":     map[string]any{"branch_prefix": prefix},
			"services": map[string]any{"db": map[string]any{"image": "alpine", "cpus": svcCPUs, "memory": svcMem, "pids_limit": svcPIDs}},
		}
		if template != "" {
			box["template"] = template
		}
		data, err := yaml.Dump(map[string]any{
			"version":   1,
			"templates": map[string]any{template: map[string]any{"image": "alpine", "env": []string{env}}},
			"boxes":     map[string]any{"dev": box},
		})
		if err != nil {
			t.Skip()
		}
		checkProjectInvariants(t, data)
	})
}

func FuzzCanonicalNetworkAllowEntry(f *testing.F) {
	for _, seed := range []string{"api.example.com:443", "[::1]:22", "10.0.0.0/8:22", "*:443", "EXAMPLE.com.:80", "-x:1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, entry string) {
		canon, err := spec.CanonicalNetworkAllowEntry(entry)
		if err != nil {
			return
		}
		again, err := spec.CanonicalNetworkAllowEntry(canon)
		if err != nil || again != canon {
			t.Fatalf("canonical form is not stable: %q -> %q -> %q (%v)", entry, canon, again, err)
		}
		if strings.ContainsAny(canon, "*/ ") || strings.HasPrefix(canon, "-") {
			t.Fatalf("canonical entry %q contains a wildcard, CIDR range, or option prefix", canon)
		}
	})
}
