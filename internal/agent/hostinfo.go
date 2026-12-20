package agent

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"

	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
)

// PodmanFacts reports runtime facts for host.info.
type PodmanFacts interface {
	PodmanVersion(ctx context.Context) (version string, rootless bool, controllers []string, cgroupVersion int, selinux bool, err error)
}

// HostFacts collects host.info data with read-only file reads and podman queries.
type HostFacts struct {
	// Root prefixes every host file path (tests use a temporary directory).
	Root   string
	Podman PodmanFacts
	Driver runtime.Driver
	// User returns the current host user (defaults to os/user.Current).
	User func() (*user.User, error)
	Arch string
}

func (f HostFacts) read(p string) ([]byte, error) {
	return os.ReadFile(filepath.Join(f.Root, p))
}

func (f HostFacts) exists(p string) bool {
	_, err := os.Stat(filepath.Join(f.Root, p))
	return err == nil
}

func (f HostFacts) readInt(p string) int64 {
	raw, err := f.read(p)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	return n
}

// Collect gathers host.info (docs/04-cli-and-host-protocol.md section 4.2).
func (f HostFacts) Collect(ctx context.Context) (protocol.HostInfo, error) {
	info := protocol.HostInfo{Arch: f.Arch}
	if info.Arch == "" {
		info.Arch = goruntime.GOARCH
	}

	lookup := f.User
	if lookup == nil {
		lookup = user.Current
	}
	uid := ""
	if u, err := lookup(); err == nil {
		info.User, uid = u.Username, u.Uid
	} else {
		info.Warnings = append(info.Warnings, "cannot resolve current user: "+err.Error())
	}

	if raw, err := f.read("/etc/os-release"); err == nil {
		osr := hostfacts.ParseOSRelease(raw)
		info.OSID, info.OSVersion = osr.ID, osr.VersionID
	}
	if raw, err := f.read("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(raw))
	}

	if raw, err := f.read("/etc/subuid"); err == nil {
		info.SubUIDCount, info.SubIDOverlap = hostfacts.SubIDSummary(hostfacts.ParseSubIDs(raw), info.User, uid)
	}
	if raw, err := f.read("/etc/subgid"); err == nil {
		count, overlap := hostfacts.SubIDSummary(hostfacts.ParseSubIDs(raw), info.User, uid)
		info.SubGIDCount = count
		info.SubIDOverlap = info.SubIDOverlap || overlap
	}

	info.Systemd = f.exists("/run/systemd/system")
	if info.User != "" {
		info.Linger = f.exists(filepath.Join("/var/lib/systemd/linger", info.User))
	}

	switch raw, err := f.read("/sys/fs/selinux/enforce"); {
	case err != nil:
		info.SELinux = "disabled"
	case strings.TrimSpace(string(raw)) == "1":
		info.SELinux = "enforcing"
	default:
		info.SELinux = "permissive"
	}

	info.InotifyMaxUserWatches = f.readInt("/proc/sys/fs/inotify/max_user_watches")
	info.InotifyMaxUserInstances = f.readInt("/proc/sys/fs/inotify/max_user_instances")

	for _, dir := range []string{"/etc/cdi", "/var/run/cdi"} {
		entries, err := os.ReadDir(filepath.Join(f.Root, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			raw, err := f.read(filepath.Join(dir, e.Name()))
			if err == nil && strings.Contains(string(raw), "nvidia.com/gpu") {
				info.CDIGPUs = append(info.CDIGPUs, filepath.Join(dir, e.Name()))
			}
		}
	}

	if f.Podman != nil {
		ver, rootless, controllers, cg, _, err := f.Podman.PodmanVersion(ctx)
		if err != nil {
			info.Warnings = append(info.Warnings, err.Error())
		} else {
			info.PodmanVersion, info.Rootless, info.CgroupControllers, info.CgroupVersion = ver, rootless, controllers, cg
		}
	}
	if info.CgroupVersion == 0 {
		if raw, err := f.read("/sys/fs/cgroup/cgroup.controllers"); err == nil {
			info.CgroupVersion = 2
			if len(info.CgroupControllers) == 0 && uid != "" {
				p := "/sys/fs/cgroup/user.slice/user-" + uid + ".slice/user@" + uid + ".service/cgroup.controllers"
				if own, err := f.read(p); err == nil {
					raw = own
				}
				info.CgroupControllers = hostfacts.ParseControllers(raw)
			}
		} else {
			info.CgroupVersion = 1
		}
	}
	slices.Sort(info.CgroupControllers)

	if f.Driver != nil {
		missing, err := f.Driver.FirewallMissing(ctx)
		if err != nil {
			info.Warnings = append(info.Warnings, "firewall check failed: "+err.Error())
		}
		info.MissingFirewall = missing
	}
	return info, nil
}
