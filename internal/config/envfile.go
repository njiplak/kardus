package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/joho/godotenv"

	"ilzam.dev/kardus/internal/spec"
)

// LoadEnvFile reads a local .env file and enforces Kardus's strict /run/kardus/env rules:
// keys must match ^[A-Za-z_][A-Za-z0-9_]*$ and values must not contain '\n' or '\0'.
func LoadEnvFile(baseDir, path string) ([]EnvBinding, error) {
	resolved := path
	if !filepath.IsAbs(resolved) && baseDir != "" {
		resolved = filepath.Join(baseDir, resolved)
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return nil, spec.UsageError(fmt.Sprintf("read env_file %q", resolved), err)
	}
	parsed, err := godotenv.UnmarshalBytes(raw)
	if err != nil {
		return nil, spec.UsageError(fmt.Sprintf("parse env_file %q", resolved), err)
	}

	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make([]EnvBinding, 0, len(keys))
	for _, k := range keys {
		v := parsed[k]
		if err := spec.ValidateEnvKey(k); err != nil {
			return nil, err
		}
		if err := spec.ValidateEnvValue(k, v); err != nil {
			return nil, err
		}
		out = append(out, EnvBinding{Key: k, Value: v, HasValue: true})
	}
	return out, nil
}
