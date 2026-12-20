//go:build !linux

package runtime

import "ilzam.dev/kardus/internal/spec"

// InstallFirewall is only available on Linux hosts.
func InstallFirewall(netnsPath string, fs FirewallSpec) error {
	return spec.PrerequisiteError("namespace firewall rules need a Linux host", nil)
}

// FirewallInstalled is only available on Linux hosts.
func FirewallInstalled(netnsPath string) (bool, error) {
	return false, spec.PrerequisiteError("namespace firewall rules need a Linux host", nil)
}
