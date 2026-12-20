package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

var hosts = map[string]config.HostConfig{
	"hetzner": {SSH: "a@h", Tags: []string{"arch:amd64", "eu", "fast-net"}},
	"homelab": {SSH: "b@h", Tags: []string{"arch:arm64", "gpu", "high-ram"}},
	"ovh":     {SSH: "c@h", Tags: []string{"arch:amd64", "eu"}},
}

func box(host string, need ...string) *config.ResolvedBox {
	return &config.ResolvedBox{
		Identity: spec.Identity{Scope: spec.ScopeProject, Owner: "ilzam", ProjectID: "github.com/x/y", Box: "dev"},
		Host:     host,
		Need:     need,
	}
}

func TestCandidates(t *testing.T) {
	cases := []struct {
		name     string
		box      *config.ResolvedBox
		want     []string
		explicit bool
		code     int
	}{
		{"explicit", box("homelab"), []string{"homelab"}, true, 0},
		{"unknown explicit", box("nope"), nil, false, spec.ExitUsageConfig},
		{"auto matches tags", box("auto", "eu"), []string{"hetzner", "ovh"}, false, 0},
		{"tags", box("", "eu"), []string{"hetzner", "ovh"}, false, 0},
		{"arch tag", box("", "arch:arm64"), []string{"homelab"}, false, 0},
		{"all tags required", box("", "eu", "gpu"), nil, false, spec.ExitUsageConfig},
		{"no need matches all", box(""), []string{"hetzner", "homelab", "ovh"}, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, explicit, err := Candidates(c.box, hosts)
			if spec.ExitCode(err) != c.code || !slices.Equal(got, c.want) || explicit != c.explicit {
				t.Fatalf("Candidates = %v, %v, %v", got, explicit, err)
			}
		})
	}
	if _, _, err := Candidates(box(""), nil); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("no hosts: %v", err)
	}
}

func TestSelectPromptsOnceAndCaches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "placement.json")
	prompts := 0
	sel := &Selector{Hosts: hosts, Cache: LoadCache(path), Prompt: func(string, []string) (string, error) {
		prompts++
		return "ovh", nil
	}}
	p, err := sel.Select(box("", "eu"))
	if err != nil || p.HostName != "ovh" || p.Cached {
		t.Fatalf("first select = %+v, %v", p, err)
	}

	sel2 := &Selector{Hosts: hosts, Cache: LoadCache(path)}
	p, err = sel2.Select(box("", "eu"))
	if err != nil || p.HostName != "ovh" || !p.Cached || prompts != 1 {
		t.Fatalf("cached select = %+v, %v (prompts %d)", p, err, prompts)
	}

	// Non-interactive tie without a cache entry is a usage error.
	sel3 := &Selector{Hosts: hosts, Cache: LoadCache(filepath.Join(t.TempDir(), "p.json"))}
	if _, err := sel3.Select(box("", "eu")); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("non-interactive tie: %v", err)
	}
	// Single candidates never prompt.
	if p, err := sel3.Select(box("", "gpu")); err != nil || p.HostName != "homelab" {
		t.Fatalf("single candidate = %+v, %v", p, err)
	}
}

func TestLocateRefusesDuplicateWhenHostIsUnreachable(t *testing.T) {
	ctx := context.Background()
	probe := func(found string, down ...string) func(context.Context, string) (bool, error) {
		return func(_ context.Context, h string) (bool, error) {
			if slices.Contains(down, h) {
				return false, spec.TransportError("unreachable", nil)
			}
			return h == found, nil
		}
	}
	if h, ok, err := Locate(ctx, []string{"a", "b"}, probe("b")); err != nil || !ok || h != "b" {
		t.Fatalf("found = %q %v %v", h, ok, err)
	}
	if _, ok, err := Locate(ctx, []string{"a", "b"}, probe("")); err != nil || ok {
		t.Fatalf("not found = %v %v", ok, err)
	}
	if _, _, err := Locate(ctx, []string{"a", "b"}, probe("", "b")); spec.ExitCode(err) != spec.ExitTransport {
		t.Fatalf("unreachable candidate: %v", err)
	}
	// The box is found on a reachable host even when another host is down.
	if h, ok, err := Locate(ctx, []string{"a", "b"}, probe("a", "b")); err != nil || !ok || h != "a" {
		t.Fatalf("found despite down host = %q %v %v", h, ok, err)
	}
	if _, _, err := Locate(ctx, []string{"a"}, func(context.Context, string) (bool, error) { return false, errors.New("boom") }); err == nil {
		t.Fatal("non-transport errors must propagate")
	}
}

func TestSelectAutoPicksLeastLoadedHost(t *testing.T) {
	b := box("auto", "eu")
	b.CPUs = 2
	b.MemoryBytes = 4 << 30
	b.PIDsLimit = 512
	stats := map[string]protocol.HostStats{
		"hetzner": {TotalCPUs: 8, FreeCPUs: 1.5, TotalRAMBytes: 16 << 30, FreeRAMBytes: 2 << 30, ActiveBoxes: 4},
		"ovh":     {TotalCPUs: 8, FreeCPUs: 6.5, TotalRAMBytes: 16 << 30, FreeRAMBytes: 12 << 30, ActiveBoxes: 1},
	}
	p, err := SelectAuto(b, hosts, stats)
	if err != nil {
		t.Fatalf("SelectAuto: %v", err)
	}
	if p.HostName != "ovh" {
		t.Fatalf("SelectAuto picked %q, want ovh", p.HostName)
	}
}
