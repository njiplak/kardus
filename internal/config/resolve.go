package config

import (
	"fmt"

	"ilzam.dev/kardus/internal/spec"
)

// validate checks the fully merged box once, after every layer has been applied.
// Checking the merged result (instead of each manifest on its own) closes gaps where
// one layer sets a value that is only invalid in combination with another layer.
func (b *boxBuilder) validate(boxName string) error {
	fail := func(format string, args ...any) error {
		return spec.UsageError(fmt.Sprintf("box %q ", boxName)+fmt.Sprintf(format, args...), nil)
	}
	if b.image == "" {
		return fail("has no image configured")
	}
	if !validCPUs(b.cpus) {
		return fail("cpus must be a finite positive number")
	}
	if b.pidsLimit <= 0 {
		return fail("pids_limit must be positive")
	}
	if b.host != "" {
		if err := spec.ValidateName("host", b.host); err != nil {
			return err
		}
	}
	for _, tag := range b.need {
		if err := spec.ValidateTag(tag); err != nil {
			return err
		}
	}
	if err := firstErr(
		spec.ValidateAbsPath("shell", b.shell),
		spec.ValidateAbsPath("workdir", b.workdir),
		spec.ValidateBranchPrefix(b.branchPref),
		validateRuntime("runtime", b.runtime),
	); err != nil {
		return err
	}
	switch b.syncMode {
	case "git", "manual", "push-on-up":
	default:
		return fail("invalid sync.mode %q", b.syncMode)
	}
	return nil
}

// resolveServices validates every sidecar and fills unset limits from the defaults
// captured before templates and boxes (docs/02-security-and-os-portability.md section 4.1).
func (b *boxBuilder) resolveServices(boxName string) (map[string]ResolvedService, map[string]spec.ServiceHashInput, error) {
	resolved := make(map[string]ResolvedService, len(b.services))
	hashed := make(map[string]spec.ServiceHashInput, len(b.services))
	for _, name := range sortedKeys(b.services) {
		svc := b.services[name]
		if svc.Image == nil || *svc.Image == "" {
			return nil, nil, spec.UsageError(fmt.Sprintf("box %q service %q has no image", boxName, name), nil)
		}
		domain, image, err := spec.ValidateImageRef(*svc.Image)
		if err != nil {
			return nil, nil, err
		}

		prefix := "services." + name + "."
		for _, field := range []string{"cpus", "memory", "pids_limit"} {
			if _, set := b.origins[prefix+field]; !set {
				b.origins[prefix+field] = b.sidecar.origins[field]
			}
		}
		cpus := b.sidecar.cpus
		if svc.CPUs != nil {
			cpus = *svc.CPUs
		}
		if !validCPUs(cpus) {
			return nil, nil, spec.UsageError(fmt.Sprintf("box %q service %q cpus must be a finite positive number", boxName, name), nil)
		}
		memory := b.sidecar.memory
		if svc.Memory != nil {
			memory = *svc.Memory
		}
		memBytes, err := parseRAMBytes(memory)
		if err != nil {
			return nil, nil, err
		}
		pids := b.sidecar.pidsLimit
		if svc.PIDsLimit != nil {
			pids = *svc.PIDsLimit
		}
		if pids <= 0 {
			return nil, nil, spec.UsageError(fmt.Sprintf("box %q service %q pids_limit must be positive", boxName, name), nil)
		}

		env := make([]EnvBinding, 0, len(svc.Env))
		envHash := make([]string, 0, len(svc.Env))
		for _, raw := range svc.Env {
			k, v, hasVal, err := spec.ParseEnvEntry(raw)
			if err != nil {
				return nil, nil, err
			}
			if !hasVal {
				return nil, nil, spec.PolicyError(fmt.Sprintf("service %q env %q must be literal KEY=VALUE", name, raw), nil)
			}
			env = append(env, EnvBinding{Key: k, Value: v, HasValue: true})
			envHash = append(envHash, k+"="+v)
		}

		resolved[name] = ResolvedService{
			Name:        name,
			Image:       image,
			ImageDomain: domain,
			CPUs:        cpus,
			Memory:      memory,
			MemoryBytes: memBytes,
			PIDsLimit:   pids,
			Env:         env,
		}
		hashed[name] = spec.ServiceHashInput{
			Image:       image,
			CPUs:        cpus,
			MemoryBytes: memBytes,
			PIDsLimit:   pids,
			Env:         envHash,
		}
	}
	return resolved, hashed, nil
}
