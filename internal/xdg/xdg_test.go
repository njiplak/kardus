package xdg

import (
	"path/filepath"
	"testing"
)

func TestResolveDefaultsWithoutXDG(t *testing.T) {
	p := Resolve("/Users/ilzam", func(string) string { return "" })

	if got, want := p.GlobalConfigFile(), filepath.Join("/Users/ilzam", ".config", "kardus", "kardus.yml"); got != want {
		t.Fatalf("GlobalConfigFile() = %q, want %q", got, want)
	}
	if got, want := p.TrustStoreFile(), filepath.Join("/Users/ilzam", ".local", "state", "kardus", "trust.json"); got != want {
		t.Fatalf("TrustStoreFile() = %q, want %q", got, want)
	}
	if got, want := p.PlacementCacheFile(), filepath.Join("/Users/ilzam", ".cache", "kardus", "placement.json"); got != want {
		t.Fatalf("PlacementCacheFile() = %q, want %q", got, want)
	}
	if got, want := p.SSHControlPath(), filepath.Join("/Users/ilzam", ".cache", "kardus", "ssh", "%C"); got != want {
		t.Fatalf("SSHControlPath() = %q, want %q", got, want)
	}
	if got, want := p.HostAgentBinary("0.1.0"), filepath.Join("/Users/ilzam", ".local", "share", "kardus", "agent", "0.1.0", "kardus"); got != want {
		t.Fatalf("HostAgentBinary() = %q, want %q", got, want)
	}
	if got, want := p.HostBoxStateFile("kardus-9f8e7d6c5b4a"), filepath.Join("/Users/ilzam", ".local", "state", "kardus", "boxes", "kardus-9f8e7d6c5b4a.json"); got != want {
		t.Fatalf("HostBoxStateFile() = %q, want %q", got, want)
	}
}

func TestResolveHonorsXDGEnv(t *testing.T) {
	env := map[string]string{
		"XDG_CONFIG_HOME": "/tmp/cfg",
		"XDG_STATE_HOME":  "/tmp/state",
		"XDG_CACHE_HOME":  "/tmp/cache",
		"XDG_DATA_HOME":   "/tmp/data",
	}
	p := Resolve("/Users/ilzam", func(k string) string { return env[k] })

	if got, want := p.GlobalConfigFile(), filepath.Join("/tmp/cfg", "kardus", "kardus.yml"); got != want {
		t.Fatalf("GlobalConfigFile() = %q, want %q", got, want)
	}
	if got, want := p.TrustStoreFile(), filepath.Join("/tmp/state", "kardus", "trust.json"); got != want {
		t.Fatalf("TrustStoreFile() = %q, want %q", got, want)
	}
	if got, want := p.AgentCacheDir("0.2.0"), filepath.Join("/tmp/cache", "kardus", "agents", "0.2.0"); got != want {
		t.Fatalf("AgentCacheDir() = %q, want %q", got, want)
	}
	if got, want := p.HostAgentBinary("0.2.0"), filepath.Join("/tmp/data", "kardus", "agent", "0.2.0", "kardus"); got != want {
		t.Fatalf("HostAgentBinary() = %q, want %q", got, want)
	}
}

func TestResolveIgnoresRelativeXDGEnv(t *testing.T) {
	p := Resolve("/Users/ilzam", func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "relative/cfg"
		}
		return ""
	})
	if got, want := p.GlobalConfigFile(), filepath.Join("/Users/ilzam", ".config", "kardus", "kardus.yml"); got != want {
		t.Fatalf("GlobalConfigFile() = %q, want %q (relative XDG_CONFIG_HOME must be ignored)", got, want)
	}
}
