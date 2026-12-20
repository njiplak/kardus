package config

import (
	"fmt"
	"strings"
)

// scopeRule says whether one manifest kind may set a field.
type scopeRule int

const (
	allowed   scopeRule = iota
	forbidden           // setting the field fails with ExitPolicyTrust (code 3)
	trueOnly            // the field may only be set to true (network blocks in project manifests)
)

// Merge kinds from docs/03-config-kardus-yml.md section 2.1.
const (
	mergeReplace   = "replace"
	mergeRecursive = "recursive"
	mergeByKey     = "by key"
	mergeByPort    = "by port"
	mergeRemove    = "remove"
	mergeUnion     = "union"
	mergeTighten   = "tighten only"
)

// fieldRule is one row of the field reference in docs/03-config-kardus-yml.md section 6.
// The fieldRules table is the single source of truth for scope checks, merge kinds,
// spec_hash membership, JSON Schema descriptions, and the documentation table itself
// (TestDocsFieldTableMatchesRegistry fails when the two drift apart).
type fieldRule struct {
	Path        string
	Type        string
	Default     string
	Merge       string
	Global      scopeRule
	Project     scopeRule
	Local       scopeRule
	Hashed      bool // included in dev.ilzam.kardus.spec_hash (docs/04-cli-and-host-protocol.md section 5.2)
	Description string
}

var fieldRules = []fieldRule{
	{Path: "version", Type: "integer", Default: "`1`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Schema version identifier (`1`)."},
	{Path: "owner", Type: "string", Default: "prompted once", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: forbidden, Description: "Owner label saved on first `kardus init` or `kardus host add`."},
	{Path: "defaults.*", Type: "map", Default: "built-in", Merge: mergeRecursive, Global: allowed, Project: forbidden, Local: forbidden, Description: "Workstation-wide fallback settings."},
	{Path: "mcp.*", Type: "map", Default: "deny all", Merge: mergeRecursive, Global: allowed, Project: forbidden, Local: forbidden, Description: "Host and closed MCP action guardrails for Layer 4 `kardus-mcp`."},
	{Path: "hosts.<name>.ssh", Type: "string", Default: "none", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: forbidden, Description: "SSH target (`user@host`, `user@host:port`, or `~/.ssh/config` alias)."},
	{Path: "hosts.<name>.tags", Type: "list", Default: "`[]`", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: forbidden, Description: "Capability tags matched by box `need` selectors."},
	{Path: "hosts.<name>.runtime", Type: "string", Default: "`podman`", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: forbidden, Description: "Runtime engine (`podman` in Layer 1, with `incus` or `docker` optional later)."},
	{Path: "hosts.<name>.policy.*", Type: "map", Default: "strict", Merge: mergeRecursive, Global: allowed, Project: forbidden, Local: forbidden, Description: "Resource caps (combined box + sidecars), GPU approval, exposure, and registry rules."},
	{Path: "project", Type: "string", Default: "Git remote", Merge: mergeReplace, Global: forbidden, Project: allowed, Local: forbidden, Description: "Readable project name stored in OCI labels."},
	{Path: "templates.<name>", Type: "map", Default: "none", Merge: mergeRecursive, Global: allowed, Project: allowed, Local: allowed, Description: "Reusable box blueprint (`extends`, `image`, `shell`, `workdir`, limits, ports, env)."},
	{Path: "boxes.<name>.template", Type: "string", Default: "`base`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Template name referenced by this box."},
	{Path: "boxes.<name>.image", Type: "string", Default: "template", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "OCI image reference (resolved to a digest at creation and checked against `allowed_registries`)."},
	{Path: "boxes.<name>.shell", Type: "string", Default: "`/bin/bash`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Absolute path of the shell that `kardus sh` starts (falls back to `/bin/sh`)."},
	{Path: "boxes.<name>.workdir", Type: "string", Default: "`/workspace`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Absolute working directory for `kardus sh` and `kardus run`."},
	{Path: "boxes.<name>.host", Type: "string", Default: "defaults", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: allowed, Description: "Personal host name from global `hosts`. Forbidden in shared `./kardus.yml`."},
	{Path: "boxes.<name>.need", Type: "list", Default: "`[]`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Needed host tags, such as `[gpu]` or `[high-ram, arch:amd64]`."},
	{Path: "boxes.<name>.cpus", Type: "number", Default: "`2`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "CPU cores requested (total box + sidecars must not exceed `host.policy.max_cpus`)."},
	{Path: "boxes.<name>.memory", Type: "string", Default: "`4g`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Memory limit requested (total box + sidecars must not exceed `host.policy.max_memory`)."},
	{Path: "boxes.<name>.pids_limit", Type: "integer", Default: "`512`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Process count cap (must not exceed `host.policy.max_pids`)."},
	{Path: "boxes.<name>.gpus", Type: "int or `\"all\"`", Default: "`0`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "GPU devices passed with CDI (`--device nvidia.com/gpu=...`). Needs `policy.allow_gpu: true`."},
	{Path: "boxes.<name>.shm_size", Type: "string", Default: "`64m`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Shared memory size for `/dev/shm` (for example, `2g` for Chromium browser templates)."},
	{Path: "boxes.<name>.ports", Type: "list", Default: "`[]`", Merge: mergeByPort, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Container TCP ports mapped to `127.0.0.1` on the host."},
	{Path: "boxes.<name>.ports_unset", Type: "list", Default: "`[]`", Merge: mergeRemove, Global: allowed, Project: allowed, Local: allowed, Description: "Inherited template port numbers to remove from this box."},
	{Path: "boxes.<name>.services", Type: "map", Default: "`{}`", Merge: mergeRecursive, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Hardened sidecar containers (literal `KEY=VALUE` env only in Layer 1) on the box network. Unset sidecar `cpus`, `memory`, and `pids_limit` use the defaults."},
	{Path: "boxes.<name>.network.mode", Type: "string", Default: "`bridge`", Merge: mergeTighten, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "`bridge`, `restricted`, or `none`. Project files can only tighten toward `none`."},
	{Path: "boxes.<name>.network.allow", Type: "list", Default: "`[]`", Merge: mergeUnion, Global: allowed, Project: allowed, Local: allowed, Hashed: true, Description: "Approved `host:port` egress destinations (DNS name or IP address, no wildcards or CIDR ranges) for `restricted` mode (project additions need trust approval)."},
	{Path: "boxes.<name>.network.block_metadata", Type: "bool", Default: "`true`", Merge: mergeReplace, Global: allowed, Project: trueOnly, Local: allowed, Hashed: true, Description: "Blocks cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`). Project files cannot set `false`."},
	{Path: "boxes.<name>.network.block_private", Type: "bool", Default: "`true`", Merge: mergeReplace, Global: allowed, Project: trueOnly, Local: allowed, Hashed: true, Description: "Blocks RFC 1918, RFC 6598 (`100.64.0.0/10`), link-local, and IPv6 unique local ranges. Project files cannot set `false`."},
	{Path: "boxes.<name>.idle_timeout", Type: "duration", Default: "`0`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Layer 2 opt-in idle reaper timeout (`0` keeps the box running). Stored in host state file only."},
	{Path: "boxes.<name>.sync.mode", Type: "string", Default: "`git`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "`git` (primary code transport), `manual` (tar artifacts), or `push-on-up` (tar artifacts)."},
	{Path: "boxes.<name>.sync.branch_prefix", Type: "string", Default: "`ai/`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Sets the remote Git fetch refspec (`+refs/heads/<prefix>*:refs/remotes/kardus/<prefix>*`)."},
	{Path: "boxes.<name>.sync.exclude", Type: "list", Default: "defaults", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Exclude globs applied only to tar artifact sync."},
	{Path: "boxes.<name>.env", Type: "list", Default: "`[]`", Merge: mergeByKey, Global: allowed, Project: allowed, Local: allowed, Description: "`KEY=VALUE` literals or bare `KEY` names written to `/run/kardus/env` (`tmpfs`)."},
	{Path: "boxes.<name>.env_unset", Type: "list", Default: "`[]`", Merge: mergeRemove, Global: allowed, Project: allowed, Local: allowed, Description: "Inherited template env keys to remove from this box."},
	{Path: "boxes.<name>.env_file", Type: "string", Default: "none", Merge: mergeReplace, Global: allowed, Project: forbidden, Local: allowed, Description: "Local path to a `.env` file loaded at runtime (global or `kardus.local.yml` only)."},
	{Path: "boxes.<name>.on_create", Type: "list", Default: "`[]`", Merge: mergeReplace, Global: allowed, Project: allowed, Local: allowed, Description: "Commands run inside the box container once after start and initial Git or tar sync."},
}

const boxPathPrefix = "boxes.<name>."

// lookupRule returns the rule for a dotted manifest path such as "owner", "defaults",
// or "boxes.<name>.network.allow". Map rows ending in ".*" match every key below them.
func lookupRule(path string) (fieldRule, bool) {
	for _, r := range fieldRules {
		if r.Path == path {
			return r, true
		}
		if base, ok := strings.CutSuffix(r.Path, ".*"); ok && (path == base || strings.HasPrefix(path, base+".")) {
			return r, true
		}
	}
	return fieldRule{}, false
}

// boxRule returns the rule for a resolved box field such as "cpus", "env.KEY",
// "services.db.image", or "network.allow.api.example.com:443". The longest
// registered prefix wins, so per-key entries resolve to their list or map row.
func boxRule(field string) fieldRule {
	candidate := field
	for {
		if r, ok := lookupRule(boxPathPrefix + candidate); ok {
			return r
		}
		i := strings.LastIndexByte(candidate, '.')
		if i < 0 {
			panic(fmt.Sprintf("config: no field rule registered for box field %q", field))
		}
		candidate = candidate[:i]
	}
}

// scopeOf reports how a manifest of kind src may use the key at path. For a container key
// such as "hosts" or "boxes.<name>.network", the key is forbidden only when every field
// below it is forbidden. The boolean is false for keys the registry does not know.
func scopeOf(path string, src sourceKind) (scopeRule, bool) {
	if r, ok := lookupRule(path); ok {
		return r.scopeFor(src), true
	}
	found := false
	for _, r := range fieldRules {
		if !strings.HasPrefix(r.Path, path+".") {
			continue
		}
		found = true
		if r.scopeFor(src) != forbidden {
			return allowed, true
		}
	}
	if found {
		return forbidden, true
	}
	return allowed, false
}

func (r fieldRule) scopeFor(src sourceKind) scopeRule {
	switch src {
	case sourceProject:
		return r.Project
	case sourceLocal:
		return r.Local
	case sourceGlobal:
		return r.Global
	default:
		return allowed
	}
}
