package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ExplainedField is one resolved box field, its value, and the layer that set it.
type ExplainedField struct {
	Field              string `json:"field"`
	Value              string `json:"value"`
	Source             string `json:"source"`
	Via                string `json:"via,omitempty"`
	RecreatesContainer bool   `json:"recreates_container"` // field is part of spec_hash
}

// Explain lists every resolved field of the box in a stable order with its origin.
// Env values are masked so the output is safe to paste into issues and CI logs.
func (b *ResolvedBox) Explain() []ExplainedField {
	var out []ExplainedField
	add := func(field, value string) {
		o, ok := b.Origins[field]
		if !ok {
			o = Origin{Source: sourceBuiltin.String()}
		}
		out = append(out, ExplainedField{
			Field:              field,
			Value:              value,
			Source:             o.Source,
			Via:                o.Via,
			RecreatesContainer: boxRule(field).Hashed,
		})
	}
	list := func(items []string) string { return "[" + strings.Join(items, ", ") + "]" }

	if b.Template != "" {
		add("template", b.Template)
	}
	if b.Host != "" {
		add("host", b.Host)
	}
	add("need", list(b.Need))
	add("image", b.Image)
	add("shell", b.Shell)
	add("workdir", b.Workdir)
	add("cpus", strconv.FormatFloat(b.CPUs, 'g', -1, 64))
	add("memory", b.Memory)
	add("pids_limit", strconv.FormatInt(b.PIDsLimit, 10))
	add("gpus", b.GPUs)
	add("shm_size", b.ShmSize)
	add("idle_timeout", b.IdleTimeout.String())
	for _, p := range b.Ports {
		add("ports."+strconv.Itoa(p), strconv.Itoa(p))
	}
	for _, name := range sortedKeys(b.Services) {
		svc := b.Services[name]
		prefix := "services." + name + "."
		add(prefix+"image", svc.Image)
		add(prefix+"cpus", strconv.FormatFloat(svc.CPUs, 'g', -1, 64))
		add(prefix+"memory", svc.Memory)
		add(prefix+"pids_limit", strconv.FormatInt(svc.PIDsLimit, 10))
		if len(svc.Env) > 0 {
			keys := make([]string, 0, len(svc.Env))
			for _, e := range svc.Env {
				keys = append(keys, e.Key+"=***")
			}
			add(prefix+"env", list(keys))
		}
	}
	add("network.mode", b.Network.Mode)
	for _, entry := range b.Network.Allow {
		value := entry
		if slices.Contains(b.Trust.NetworkAllow, entry) {
			value += " (needs trust)"
		}
		add("network.allow."+entry, value)
	}
	add("network.block_metadata", strconv.FormatBool(b.Network.BlockMetadata))
	add("network.block_private", strconv.FormatBool(b.Network.BlockPrivate))
	add("sync.mode", b.Sync.Mode)
	add("sync.branch_prefix", b.Sync.BranchPrefix)
	add("sync.exclude", list(b.Sync.Exclude))
	for _, e := range b.Env {
		add("env."+e.Key, maskEnv(e, slices.Contains(b.Trust.EnvNames, e.Key)))
	}
	if b.EnvFile != "" {
		add("env_file", b.EnvFile)
	}
	add("on_create", fmt.Sprintf("%d command(s)", len(b.OnCreate)))
	return out
}

func maskEnv(e EnvBinding, needsTrust bool) string {
	switch {
	case e.HasValue:
		return "*** (literal)"
	case needsTrust:
		return "(from workstation, needs trust)"
	default:
		return "(from workstation)"
	}
}
