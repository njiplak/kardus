package runtime

import (
	"fmt"
	"path"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// ValidateCreate re-checks a box.create request on the host agent side so a malformed
// or tampered request never reaches podman.
func ValidateCreate(p protocol.BoxCreateParams) error {
	if p.Scope != spec.ScopeProject && p.Scope != spec.ScopeGlobal {
		return spec.UsageError(fmt.Sprintf("invalid scope %q", p.Scope), nil)
	}
	if err := spec.ValidateName("owner", p.Owner); err != nil {
		return err
	}
	if err := spec.ValidateName("box", p.Box); err != nil {
		return err
	}
	if p.Template != "" {
		if err := spec.ValidateName("template", p.Template); err != nil {
			return err
		}
	}
	if p.Scope == spec.ScopeProject && p.ProjectID == "" {
		return spec.UsageError("project boxes need a project_id", nil)
	}
	if _, _, err := spec.ValidateImageRef(p.Image); err != nil {
		return err
	}
	if _, err := boxLimits(p); err != nil {
		return err
	}
	if _, err := parseBytes("shm_size", p.ShmSize); err != nil {
		return err
	}
	if _, err := gpuArgs(p.GPUs); err != nil {
		return err
	}
	for _, port := range p.Ports {
		if err := spec.ValidatePort(port); err != nil {
			return err
		}
	}
	if _, ok := spec.NetworkModeRank(p.Network.Mode); !ok {
		return spec.UsageError(fmt.Sprintf("invalid network.mode %q", p.Network.Mode), nil)
	}
	for _, a := range p.Network.Allow {
		if err := spec.ValidateNetworkAllowEntry(a); err != nil {
			return err
		}
	}
	if p.Workdir != "" && (!path.IsAbs(p.Workdir) || path.Clean(p.Workdir) != p.Workdir) {
		return spec.UsageError(fmt.Sprintf("workdir %q must be a clean absolute path", p.Workdir), nil)
	}
	for name, svc := range p.Services {
		if err := spec.ValidateName("service", name); err != nil {
			return err
		}
		if _, _, err := spec.ValidateImageRef(svc.Image); err != nil {
			return err
		}
		if _, err := sidecarLimits(name, svc); err != nil {
			return err
		}
		for _, e := range svc.Env {
			_, _, hasVal, err := spec.ParseEnvEntry(e)
			if err != nil {
				return err
			}
			if !hasVal {
				return spec.PolicyError(fmt.Sprintf("service %q env %q must be a literal KEY=VALUE", name, e), nil)
			}
		}
	}
	return nil
}
