package xdg

import (
	"fmt"
	"os"
	"path/filepath"
)

// Paths resolves Kardus directories using XDG environment variables with
// spec-mandated ~/.config, ~/.local/state, ~/.local/share, and ~/.cache
// fallbacks even on macOS.
type Paths struct {
	ConfigHome string
	StateHome  string
	CacheHome  string
	DataHome   string
}

// Default resolves XDG paths from the current process environment and home directory.
func Default() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	return Resolve(home, os.Getenv), nil
}

// Resolve builds Paths deterministically from a home directory and env lookup function.
func Resolve(homeDir string, getenv func(string) string) Paths {
	pick := func(envKey string, fallbackParts ...string) string {
		// The XDG Base Directory spec says relative paths are invalid and must be ignored.
		if getenv != nil {
			if v := getenv(envKey); v != "" && filepath.IsAbs(v) {
				return filepath.Clean(v)
			}
		}
		parts := append([]string{homeDir}, fallbackParts...)
		return filepath.Join(parts...)
	}

	return Paths{
		ConfigHome: pick("XDG_CONFIG_HOME", ".config"),
		StateHome:  pick("XDG_STATE_HOME", ".local", "state"),
		CacheHome:  pick("XDG_CACHE_HOME", ".cache"),
		DataHome:   pick("XDG_DATA_HOME", ".local", "share"),
	}
}

func (p Paths) GlobalConfigFile() string {
	return filepath.Join(p.ConfigHome, "kardus", "kardus.yml")
}

func (p Paths) TrustStoreFile() string {
	return filepath.Join(p.StateHome, "kardus", "trust.json")
}

func (p Paths) PlacementCacheFile() string {
	return filepath.Join(p.CacheHome, "kardus", "placement.json")
}

func (p Paths) AgentCacheDir(ver string) string {
	return filepath.Join(p.CacheHome, "kardus", "agents", ver)
}

func (p Paths) SSHControlDir() string {
	return filepath.Join(p.CacheHome, "kardus", "ssh")
}

func (p Paths) SSHControlPath() string {
	return filepath.Join(p.SSHControlDir(), "%C")
}

func (p Paths) HostAgentBinary(ver string) string {
	return filepath.Join(p.DataHome, "kardus", "agent", ver, "kardus")
}

func (p Paths) HostBoxStateFile(boxID string) string {
	return filepath.Join(p.StateHome, "kardus", "boxes", boxID+".json")
}
