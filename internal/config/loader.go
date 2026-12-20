package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/xdg"
)

// LoadOptions controls how ConfigLoader discovers and loads manifests.
type LoadOptions struct {
	GlobalFile  string              // Explicit --config flag
	ProjectFile string              // Explicit --file flag
	WorkDir     string              // Starting directory for project discovery
	HomeDir     string              // User home directory
	Paths       xdg.Paths           // XDG paths
	Getenv      func(string) string // Env lookup (defaults to os.Getenv)
}

// ConfigLoader is the Go interface from docs/01-architecture.md section 6.1.
type ConfigLoader interface {
	Load(opts LoadOptions) (*LoadedConfig, error)
}

// FileLoader is the standard Layer 1 filesystem-backed ConfigLoader.
type FileLoader struct{}

// LoadedConfig holds parsed manifests and discovery metadata ready for box resolution.
type LoadedConfig struct {
	GlobalPath  string
	ProjectPath string
	LocalPath   string
	ProjectDir  string
	GitRoot     string
	ProjectID   string
	LocalSHA256 string // hex SHA-256 of the local manifest bytes, used as its trust key

	Global  *GlobalManifest
	Project *ProjectManifest
	Local   *LocalManifest

	getenv func(string) string
}

// Load discovers, parses, and validates global, project, and local manifests.
func (FileLoader) Load(opts LoadOptions) (*LoadedConfig, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home dir: %w", err)
		}
	}

	paths := opts.Paths
	if paths.ConfigHome == "" {
		paths = xdg.Resolve(homeDir, getenv)
	}

	globalPath := opts.GlobalFile
	if globalPath == "" {
		globalPath = getenv("KARDUS_CONFIG")
	}
	if globalPath == "" {
		globalPath = paths.GlobalConfigFile()
	}

	globalManifest := &GlobalManifest{Version: 1}
	if data, err := os.ReadFile(globalPath); err == nil {
		globalManifest, err = ParseGlobalManifest(data)
		if err != nil {
			return nil, err
		}
	} else if !isNotExist(err) || opts.GlobalFile != "" {
		return nil, spec.UsageError(fmt.Sprintf("read global manifest %s", globalPath), err)
	}

	lc := &LoadedConfig{
		GlobalPath: globalPath,
		Global:     globalManifest,
		getenv:     getenv,
	}

	// Discover or load explicit project manifest.
	projectFile := opts.ProjectFile
	if projectFile == "" {
		projectFile = getenv("KARDUS_PROJECT_FILE")
	}

	var disc Discovery
	if projectFile != "" {
		absProj, err := filepath.Abs(projectFile)
		if err != nil {
			return nil, err
		}
		dir := filepath.Dir(absProj)
		gitRoot := findGitRoot(dir, homeDir)
		disc = Discovery{
			ProjectFile: absProj,
			ProjectDir:  dir,
			GitRoot:     gitRoot,
			ProjectID:   ResolveProjectID(dir, gitRoot),
		}
		localCandidate := filepath.Join(dir, "kardus.local.yml")
		if fileExists(localCandidate) {
			disc.LocalFile = localCandidate
		}
	} else {
		workDir := opts.WorkDir
		if workDir == "" {
			var err error
			workDir, err = os.Getwd()
			if err != nil {
				return nil, err
			}
		}
		var err error
		disc, err = DiscoverProject(workDir, homeDir)
		if err != nil {
			return nil, err
		}
	}

	if disc.ProjectFile != "" {
		data, err := os.ReadFile(disc.ProjectFile)
		if err != nil {
			return nil, spec.UsageError(fmt.Sprintf("read project manifest %s", disc.ProjectFile), err)
		}
		projManifest, err := ParseProjectManifest(data)
		if err != nil {
			return nil, err
		}
		lc.ProjectPath = disc.ProjectFile
		lc.ProjectDir = disc.ProjectDir
		lc.GitRoot = disc.GitRoot
		lc.ProjectID = disc.ProjectID
		lc.Project = projManifest

		if disc.LocalFile != "" {
			if gitTracks(disc.LocalFile) {
				return nil, spec.PolicyError(fmt.Sprintf("%s is tracked by git; kardus.local.yml must be a personal untracked file (run git rm --cached kardus.local.yml and add it to .gitignore)", disc.LocalFile), nil).
					WithReason(spec.ReasonPolicyDenied, "ask the user to untrack kardus.local.yml: git rm --cached kardus.local.yml")
			}
			localData, err := os.ReadFile(disc.LocalFile)
			if err != nil {
				return nil, spec.UsageError(fmt.Sprintf("read local manifest %s", disc.LocalFile), err)
			}
			localManifest, err := ParseLocalManifest(localData)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(localData)
			lc.LocalPath = disc.LocalFile
			lc.LocalSHA256 = hex.EncodeToString(sum[:])
			lc.Local = localManifest
		}
	}

	return lc, nil
}

// ResolveBox resolves a box name using docs/03-config-kardus-yml.md sections 2 and 8.2,
// applies the 6-level precedence merge rules, and computes spec_hash and trust requirements.
func (lc *LoadedConfig) ResolveBox(name string, forceGlobal bool, cli CLIOverrides) (*ResolvedBox, error) {
	scope, boxName, err := lc.selectBox(name, forceGlobal)
	if err != nil {
		return nil, err
	}

	b := newBuiltinBuilder()
	if lc.Global != nil {
		if err := b.applyDefaults(lc.Global.Defaults); err != nil {
			return nil, err
		}
	}
	b.snapshotSidecarDefaults()

	// Determine effective template name for this box (highest precedence wins, default "base" if defined).
	tmplName := lc.resolveTemplateName(scope, boxName)
	if tmplName != "" {
		if err := lc.applyTemplateChain(b, tmplName, scope == spec.ScopeProject, nil); err != nil {
			return nil, err
		}
		b.template = tmplName
	}

	switch scope {
	case spec.ScopeGlobal:
		if box, ok := lc.Global.Boxes[boxName]; ok {
			if err := b.applyBox(box, sourceGlobal); err != nil {
				return nil, err
			}
		}
	case spec.ScopeProject:
		if lc.Project != nil {
			if box, ok := lc.Project.Boxes[boxName]; ok {
				if err := b.applyBox(box, sourceProject); err != nil {
					return nil, err
				}
			}
		}
		if lc.Local != nil {
			if box, ok := lc.Local.Boxes[boxName]; ok {
				if err := b.applyBox(box, sourceLocal); err != nil {
					return nil, err
				}
			}
		}
	}

	// Precedence 2: workstation environment variables (KARDUS_HOST).
	if lc.getenv != nil {
		if envHost := lc.getenv("KARDUS_HOST"); envHost != "" {
			if err := setField(b, "host", layer{src: sourceEnv, via: "KARDUS_HOST"}, &envHost, &b.host); err != nil {
				return nil, err
			}
		}
	}

	// Precedence 1: CLI flags.
	cliLayer := layer{src: sourceCLI, via: "flag"}
	err = firstErr(
		setField(b, "host", cliLayer, nonEmpty(cli.Host), &b.host),
		setField(b, "cpus", cliLayer, cli.CPUs, &b.cpus),
		setField(b, "memory", cliLayer, nonEmpty(cli.Memory), &b.memory),
		setField(b, "image", cliLayer, nonEmpty(cli.Image), &b.image),
		b.applyEnv(cli.Env, nil, cliLayer),
	)
	if err != nil {
		return nil, err
	}

	return lc.finalizeBox(b, scope, boxName)
}

func (lc *LoadedConfig) selectBox(name string, forceGlobal bool) (scope string, boxName string, err error) {
	hasGlobalBox := func(n string) bool {
		return lc.Global != nil && lc.Global.Boxes != nil && mapHas(lc.Global.Boxes, n)
	}
	hasProjectBox := func(n string) bool {
		if lc.Project != nil && mapHas(lc.Project.Boxes, n) {
			return true
		}
		return false
	}

	if forceGlobal {
		if name != "" {
			if hasGlobalBox(name) {
				return spec.ScopeGlobal, name, nil
			}
			return "", "", spec.UsageError(fmt.Sprintf("unknown global box %q", name), nil)
		}
		if lc.Global != nil && len(lc.Global.Boxes) == 1 {
			for k := range lc.Global.Boxes {
				return spec.ScopeGlobal, k, nil
			}
		}
		return "", "", spec.UsageError("specify a global box name", nil)
	}

	// Project manifest present: project boxes take priority.
	if lc.Project != nil {
		if name != "" {
			if hasProjectBox(name) {
				return spec.ScopeProject, name, nil
			}
			if hasGlobalBox(name) {
				return spec.ScopeGlobal, name, nil
			}
			return "", "", spec.UsageError(fmt.Sprintf("unknown box %q", name), nil)
		}
		if len(lc.Project.Boxes) == 1 {
			for k := range lc.Project.Boxes {
				return spec.ScopeProject, k, nil
			}
		}
		if hasProjectBox("dev") {
			return spec.ScopeProject, "dev", nil
		}
		return "", "", spec.UsageError("multiple boxes defined in project manifest; specify a box name", nil)
	}

	// No project manifest: resolve from global boxes.
	if name != "" {
		if hasGlobalBox(name) {
			return spec.ScopeGlobal, name, nil
		}
		return "", "", spec.UsageError(fmt.Sprintf("unknown box %q", name), nil)
	}
	if lc.Global != nil && len(lc.Global.Boxes) == 1 {
		for k := range lc.Global.Boxes {
			return spec.ScopeGlobal, k, nil
		}
	}
	return "", "", spec.UsageError("no project manifest found; specify a global box name or run kardus init", nil)
}

func (lc *LoadedConfig) resolveTemplateName(scope, boxName string) string {
	var tmpl string
	if scope == spec.ScopeGlobal {
		if b, ok := lc.Global.Boxes[boxName]; ok && b.Template != nil {
			tmpl = *b.Template
		}
	} else {
		if lc.Project != nil {
			if b, ok := lc.Project.Boxes[boxName]; ok && b.Template != nil {
				tmpl = *b.Template
			}
		}
		if lc.Local != nil {
			if b, ok := lc.Local.Boxes[boxName]; ok && b.Template != nil {
				tmpl = *b.Template
			}
		}
	}
	if tmpl != "" {
		return tmpl
	}
	if lc.hasTemplate("base", scope == spec.ScopeProject) {
		return "base"
	}
	return ""
}

func (lc *LoadedConfig) hasTemplate(name string, includeProject bool) bool {
	if lc.Global != nil && mapHas(lc.Global.Templates, name) {
		return true
	}
	if includeProject {
		if lc.Project != nil && mapHas(lc.Project.Templates, name) {
			return true
		}
		if lc.Local != nil && mapHas(lc.Local.Templates, name) {
			return true
		}
	}
	return false
}

// applyTemplateChain resolves extends chains with cycle detection and applies
// global -> project -> local template definitions in strict precedence order.
func (lc *LoadedConfig) applyTemplateChain(b *boxBuilder, name string, includeProject bool, stack []string) error {
	if slices.Contains(stack, name) {
		return spec.UsageError(fmt.Sprintf("template extends cycle detected: %s -> %s", strings.Join(stack, " -> "), name), nil)
	}
	if !lc.hasTemplate(name, includeProject) {
		return spec.UsageError(fmt.Sprintf("unknown template %q", name), nil)
	}

	// Determine parent template name (highest precedence extends wins).
	var parent string
	if lc.Global != nil {
		if t, ok := lc.Global.Templates[name]; ok && t.Extends != nil {
			parent = *t.Extends
		}
	}
	if includeProject {
		if lc.Project != nil {
			if t, ok := lc.Project.Templates[name]; ok && t.Extends != nil {
				parent = *t.Extends
			}
		}
		if lc.Local != nil {
			if t, ok := lc.Local.Templates[name]; ok && t.Extends != nil {
				parent = *t.Extends
			}
		}
	}
	if parent != "" {
		if err := lc.applyTemplateChain(b, parent, includeProject, append(stack, name)); err != nil {
			return err
		}
	}

	if lc.Global != nil {
		if t, ok := lc.Global.Templates[name]; ok {
			if err := b.applyTemplate(name, t, sourceGlobal); err != nil {
				return err
			}
		}
	}
	if includeProject {
		if lc.Project != nil {
			if t, ok := lc.Project.Templates[name]; ok {
				if err := b.applyTemplate(name, t, sourceProject); err != nil {
					return err
				}
			}
		}
		if lc.Local != nil {
			if t, ok := lc.Local.Templates[name]; ok {
				if err := b.applyTemplate(name, t, sourceLocal); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (lc *LoadedConfig) finalizeBox(b *boxBuilder, scope, boxName string) (*ResolvedBox, error) {
	if err := b.validate(boxName); err != nil {
		return nil, err
	}
	imgDomain, imgNorm, err := spec.ValidateImageRef(b.image)
	if err != nil {
		return nil, err
	}
	memBytes, err := parseRAMBytes(b.memory)
	if err != nil {
		return nil, err
	}
	shmBytes, err := parseRAMBytes(b.shmSize)
	if err != nil {
		return nil, err
	}
	idleDur, err := b.idleTimeout.Duration()
	if err != nil {
		return nil, spec.UsageError(fmt.Sprintf("box %q idle_timeout", boxName), err)
	}

	ports := make([]int, 0, len(b.ports))
	for p := range b.ports {
		ports = append(ports, p)
	}
	slices.Sort(ports)

	allow := sortedKeys(b.allowSet)

	resolvedServices, hashServices, err := b.resolveServices(boxName)
	if err != nil {
		return nil, err
	}

	envList := make([]EnvBinding, 0, len(b.envMap))
	for _, k := range b.envOrder {
		if binding, ok := b.envMap[k]; ok {
			envList = append(envList, binding)
		}
	}

	projName := ""
	projID := ""
	repoPath := ""
	if scope == spec.ScopeProject {
		projID = lc.ProjectID
		repoPath = lc.ProjectDir
		if lc.Project != nil && lc.Project.Project != "" {
			projName = lc.Project.Project
		} else if lc.ProjectDir != "" {
			projName = spec.SanitizeName(filepath.Base(lc.ProjectDir), "workspace")
		}
	}

	owner := ""
	if lc.Global != nil {
		owner = lc.Global.Owner
	}

	// Trust covers bare env names and network.allow entries whose final origin is the project manifest.
	trustEnv := make([]string, 0)
	for _, k := range sortedKeys(b.envMap) {
		if !b.envMap[k].HasValue && b.origins["env."+k].Source == sourceProject.String() {
			trustEnv = append(trustEnv, k)
		}
	}
	trustAllow := make([]string, 0)
	for _, d := range allow {
		if b.origins["network.allow."+d].Source == sourceProject.String() {
			trustAllow = append(trustAllow, d)
		}
	}

	specHash, err := spec.ComputeSpecHash(spec.SpecHashInput{
		Image:        imgNorm,
		CPUs:         b.cpus,
		MemoryBytes:  memBytes,
		PIDsLimit:    b.pidsLimit,
		GPUs:         string(b.gpus),
		ShmSizeBytes: shmBytes,
		Ports:        ports,
		Network: spec.NetworkHashInput{
			Mode:          b.networkMode,
			Allow:         allow,
			BlockMetadata: b.blockMeta,
			BlockPrivate:  b.blockPriv,
		},
		Services: hashServices,
	})
	if err != nil {
		return nil, err
	}

	rb := &ResolvedBox{
		Identity: spec.Identity{
			Scope:     scope,
			Owner:     owner,
			Project:   projName,
			ProjectID: projID,
			Box:       boxName,
		},
		Template:     b.template,
		Host:         b.host,
		Need:         b.need,
		Runtime:      b.runtime,
		Image:        imgNorm,
		ImageDomain:  imgDomain,
		Shell:        b.shell,
		Workdir:      b.workdir,
		CPUs:         b.cpus,
		Memory:       b.memory,
		MemoryBytes:  memBytes,
		PIDsLimit:    b.pidsLimit,
		GPUs:         string(b.gpus),
		ShmSize:      b.shmSize,
		ShmSizeBytes: shmBytes,
		IdleTimeout:  idleDur,
		Ports:        ports,
		Services:     resolvedServices,
		Network: ResolvedNetwork{
			Mode:          b.networkMode,
			Allow:         allow,
			BlockMetadata: b.blockMeta,
			BlockPrivate:  b.blockPriv,
		},
		Sync: ResolvedSync{
			Mode:         b.syncMode,
			BranchPrefix: b.branchPref,
			Exclude:      b.syncExclude,
		},
		Env:      envList,
		EnvFile:  b.envFile,
		OnCreate: b.onCreate,
		Trust: TrustRequirements{
			RepoPath:     repoPath,
			EnvNames:     trustEnv,
			NetworkAllow: trustAllow,
		},
		SpecHash: specHash,
		Origins:  maps.Clone(b.origins),
	}
	if lc.LocalSHA256 != "" {
		for _, f := range rb.Explain() {
			if f.Source == sourceLocal.String() {
				rb.Trust.LocalFields = append(rb.Trust.LocalFields, f.Field+"="+f.Value)
			}
		}
		if len(rb.Trust.LocalFields) > 0 {
			rb.Trust.LocalPath, rb.Trust.LocalSHA256 = lc.LocalPath, lc.LocalSHA256
		}
	}
	return rb, nil
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func mapHas[K comparable, V any](m map[K]V, k K) bool {
	if m == nil {
		return false
	}
	_, ok := m[k]
	return ok
}
