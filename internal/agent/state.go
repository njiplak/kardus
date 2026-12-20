package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/xdg"
)

// StateStore persists mutable box state at ~/.local/state/kardus/boxes/<id>.json
// (docs/04-cli-and-host-protocol.md section 5.3).
type StateStore struct {
	Paths xdg.Paths
}

func (s *StateStore) path(id string) (string, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return "", err
	}
	return s.Paths.HostBoxStateFile(id), nil
}

// Load returns the state of box id, or nil when no state file exists.
func (s *StateStore) Load(id string) (*protocol.BoxState, error) {
	p, err := s.path(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read box state %s: %w", p, err)
	}
	var st protocol.BoxState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse box state %s: %w", p, err)
	}
	return &st, nil
}

// Save writes the state of box id atomically with mode 0600.
func (s *StateStore) Save(id string, st protocol.BoxState) error {
	p, err := s.path(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("create box state dir: %w", err)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write box state: %w", err)
	}
	tmp := f.Name()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write box state: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write box state: %w", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace box state: %w", err)
	}
	return nil
}

// Delete removes the state file of box id.
func (s *StateStore) Delete(id string) error {
	p, err := s.path(id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove box state: %w", err)
	}
	return nil
}

// ListIDs returns all box IDs that have a persisted host state file.
func (s *StateStore) ListIDs() ([]string, error) {
	dir := filepath.Join(s.Paths.StateHome, "kardus", "boxes")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if protocol.ValidateBoxID(id) == nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// SnapshotsDir returns the host directory where snapshot workspace archives live.
func (s *StateStore) SnapshotsDir() string {
	return filepath.Join(s.Paths.StateHome, "kardus", "snapshots")
}
