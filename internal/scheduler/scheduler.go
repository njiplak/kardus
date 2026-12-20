// Package scheduler is the Layer 1 Scheduler: explicit host, need tags, and a one-time
// prompt on a tie cached in placement.json (docs/01-architecture.md section 6.1).
package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// Placement records the target host chosen for a box.
type Placement struct {
	HostName string
	Host     config.HostConfig
	// Explicit is true when host came from --host, KARDUS_HOST, or a host field.
	Explicit bool
	// Cached is true when a cached tie-break choice selected the host.
	Cached bool
	// Candidates lists every host that matches the box placement rules.
	Candidates []string
}

// Candidates returns the hosts allowed for box: the explicit host, or every host whose
// tags include all need tags (including implicit arch:<arch> tags added by host add).
// When box.Host is "auto", all tag-matching hosts are candidates for live host.stats ranking.
func Candidates(box *config.ResolvedBox, hosts map[string]config.HostConfig) (names []string, explicit bool, err error) {
	if box.Host != "" && box.Host != "auto" {
		if _, ok := hosts[box.Host]; !ok {
			return nil, false, spec.UsageError(fmt.Sprintf("unknown host %q (registered hosts: %s)", box.Host, hostList(hosts)), nil)
		}
		return []string{box.Host}, true, nil
	}
	if len(hosts) == 0 {
		return nil, false, spec.UsageError("no hosts are registered; run kardus host add <name> <ssh>", nil)
	}
	for name, h := range hosts {
		if hasAllTags(h.Tags, box.Need) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		return nil, false, spec.UsageError(fmt.Sprintf("no registered host has all needed tags %v", box.Need), nil)
	}
	return names, false, nil
}

// SelectAuto chooses the least loaded matching host using live Layer 2 host.stats
// (docs/01-architecture.md section 8.2). Hosts violating host.policy are excluded.
func SelectAuto(box *config.ResolvedBox, hosts map[string]config.HostConfig, stats map[string]protocol.HostStats) (Placement, error) {
	names, _, err := Candidates(box, hosts)
	if err != nil {
		return Placement{}, err
	}
	type scored struct {
		name  string
		fits  bool
		score float64
		boxes int
	}
	var eligible []scored
	for _, n := range names {
		hc := hosts[n]
		if err := config.ValidateAgainstHostPolicy(box, n, hc); err != nil {
			continue
		}
		st, ok := stats[n]
		if !ok {
			continue
		}
		if box.GPUs != "" && box.GPUs != "0" && st.GPUCount == 0 {
			continue
		}
		fits := (st.TotalRAMBytes == 0 || st.FreeRAMBytes >= box.MemoryBytes) &&
			(st.TotalCPUs == 0 || st.FreeCPUs >= box.CPUs)
		var ramFrac, cpuFrac float64
		if st.TotalRAMBytes > 0 {
			ramFrac = float64(st.FreeRAMBytes) / float64(st.TotalRAMBytes)
		}
		if st.TotalCPUs > 0 {
			cpuFrac = st.FreeCPUs / st.TotalCPUs
		}
		eligible = append(eligible, scored{
			name:  n,
			fits:  fits,
			score: (ramFrac + cpuFrac) / 2.0,
			boxes: st.ActiveBoxes,
		})
	}
	if len(eligible) == 0 {
		return Placement{}, spec.PolicyError(fmt.Sprintf("no matching host satisfies policy and live capacity for box %q", box.Identity.Box), nil)
	}
	slices.SortFunc(eligible, func(a, b scored) int {
		if a.fits != b.fits {
			if a.fits {
				return -1
			}
			return 1
		}
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if a.boxes != b.boxes {
			return a.boxes - b.boxes
		}
		return strings.Compare(a.name, b.name)
	})
	best := eligible[0].name
	return Placement{HostName: best, Host: hosts[best], Candidates: names}, nil
}

func hasAllTags(have, need []string) bool {
	for _, n := range need {
		if !slices.Contains(have, n) {
			return false
		}
	}
	return true
}

func hostList(hosts map[string]config.HostConfig) string {
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	slices.Sort(names)
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// Selector picks one host for a box.
type Selector struct {
	Hosts map[string]config.HostConfig
	Cache *Cache
	// Prompt asks the user once to choose among candidates. Nil means non-interactive.
	Prompt func(boxName string, candidates []string) (string, error)
}

// Select resolves the placement of box. On a tie it uses the cached choice, or prompts
// once and caches the answer in placement.json.
func (s *Selector) Select(box *config.ResolvedBox) (Placement, error) {
	names, explicit, err := Candidates(box, s.Hosts)
	if err != nil {
		return Placement{}, err
	}
	pick := func(name string, cached bool) Placement {
		return Placement{HostName: name, Host: s.Hosts[name], Explicit: explicit, Cached: cached, Candidates: names}
	}
	if len(names) == 1 {
		return pick(names[0], false), nil
	}
	key := box.Identity.Hash()
	if s.Cache != nil {
		if cached, ok := s.Cache.Entries[key]; ok && slices.Contains(names, cached) {
			return pick(cached, true), nil
		}
	}
	if s.Prompt == nil {
		return Placement{}, spec.UsageError(fmt.Sprintf("box %q matches hosts %s; pass --host or set host in kardus.local.yml", box.Identity.Box, strings.Join(names, ", ")), nil)
	}
	choice, err := s.Prompt(box.Identity.Box, names)
	if err != nil {
		return Placement{}, err
	}
	if !slices.Contains(names, choice) {
		return Placement{}, spec.UsageError(fmt.Sprintf("host %q is not one of %s", choice, strings.Join(names, ", ")), nil)
	}
	if s.Cache != nil {
		s.Cache.Entries[key] = choice
		if err := s.Cache.Save(); err != nil {
			return Placement{}, err
		}
	}
	return pick(choice, false), nil
}

// Remember stores host as the known location of box in the placement cache.
func (s *Selector) Remember(box *config.ResolvedBox, host string) error {
	if s.Cache == nil {
		return nil
	}
	key := box.Identity.Hash()
	if s.Cache.Entries[key] == host {
		return nil
	}
	s.Cache.Entries[key] = host
	return s.Cache.Save()
}

// Locate asks every candidate host whether the box already exists. It fails (exit 4)
// when any candidate does not answer, so kardus up never creates a duplicate box
// (docs/03-config-kardus-yml.md section 8.2). Callers that create boxes add that
// reason to the error themselves.
func Locate(ctx context.Context, candidates []string, exists func(ctx context.Context, host string) (bool, error)) (string, bool, error) {
	var unreachable []string
	for _, h := range candidates {
		ok, err := exists(ctx, h)
		if err != nil {
			if spec.ExitCode(err) == spec.ExitTransport {
				unreachable = append(unreachable, h)
				continue
			}
			return "", false, err
		}
		if ok {
			return h, true, nil
		}
	}
	if len(unreachable) > 0 {
		return "", false, spec.TransportError(fmt.Sprintf("matching host %s did not answer (pass --host to choose explicitly)", strings.Join(unreachable, ", ")), nil).
			WithReason(spec.ReasonHostUnreachable, "pass --host <name> to skip the search, or run: kardus host check")
	}
	return "", false, nil
}

// Cache is the placement hint file $XDG_CACHE_HOME/kardus/placement.json, keyed by box
// identity hash (docs/01-architecture.md section 7.2).
type Cache struct {
	path    string
	Entries map[string]string `json:"entries"`
}

// LoadCache reads the placement cache; a missing or corrupt file yields an empty cache
// because the cache is rebuildable.
func LoadCache(path string) *Cache {
	c := &Cache{path: path, Entries: map[string]string{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	if json.Unmarshal(data, c) != nil || c.Entries == nil {
		c.Entries = map[string]string{}
	}
	return c
}

// Save writes the cache atomically.
func (c *Cache) Save() error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return fmt.Errorf("create placement cache dir: %w", err)
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.path), filepath.Base(c.path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write placement cache: %w", err)
	}
	tmp := f.Name()
	_, werr := f.Write(append(raw, '\n'))
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write placement cache: %w", err)
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace placement cache: %w", err)
	}
	return nil
}
