// Package bootstrap probes a new host read-only, plans host setup commands, and pushes
// the verified host agent binary (docs/04-cli-and-host-protocol.md section 3).
package bootstrap

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
)

var (
	homePattern     = regexp.MustCompile(`^/[A-Za-z0-9_./-]*$`)
	hostUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
)

// Probe holds read-only facts gathered over plain SSH before the host agent exists.
type Probe struct {
	Home          string
	User          string
	UID           string
	UnameArch     string
	Arch          string
	OS            hostfacts.OSRelease
	PodmanFound   bool
	PodmanVersion string
	SubUID        []hostfacts.SubIDRange
	SubGID        []hostfacts.SubIDRange
	Systemd       bool
	Linger        bool
	CgroupV2      bool
}

// RunProbe inspects target without sudo and without changing the host
// (docs/02-security-and-os-portability.md section 2.2).
func RunProbe(ctx context.Context, tr transport.Transport, target string) (Probe, error) {
	run := func(args ...string) (transport.Result, error) {
		res, err := transport.Output(ctx, tr, target, args, nil)
		if err != nil {
			return res, err
		}
		if res.ExitCode == 255 {
			return res, spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
		}
		return res, nil
	}
	must := func(args ...string) (string, error) {
		res, err := run(args...)
		if err != nil {
			return "", err
		}
		if res.ExitCode != 0 {
			return "", spec.PrerequisiteError(fmt.Sprintf("host probe %q failed on %s (exit %d): %s", strings.Join(args, " "), target, res.ExitCode, strings.TrimSpace(res.Stderr)), nil)
		}
		return LastLine(res.Stdout), nil
	}
	readFile := func(p string) ([]byte, bool, error) {
		res, err := run("tail", "-n", "+1", "/dev/null", p)
		if err != nil {
			return nil, false, err
		}
		data, ok := FileSection(res.Stdout, p)
		return data, ok && res.ExitCode == 0, nil
	}

	var p Probe
	var err error
	if p.Home, err = must(homeCommand...); err != nil {
		return p, err
	}
	if !homePattern.MatchString(p.Home) {
		return p, spec.PrerequisiteError(fmt.Sprintf("host home directory %q contains unsupported characters", p.Home), nil)
	}
	idOut, err := must("id")
	if err != nil {
		return p, err
	}
	m := idPattern.FindStringSubmatch(idOut)
	if m == nil {
		return p, spec.PrerequisiteError(fmt.Sprintf("unexpected id output %q", idOut), nil)
	}
	p.UID, p.User = m[1], m[2]
	if !hostUserPattern.MatchString(p.User) {
		return p, spec.PrerequisiteError(fmt.Sprintf("host user name %q contains unsupported characters", p.User), nil)
	}
	unameOut, err := must(unameCommand...)
	if err != nil {
		return p, err
	}
	p.UnameArch = lastField(unameOut)
	p.Arch = hostfacts.NormalizeArch(p.UnameArch)

	if data, ok, err := readFile("/etc/os-release"); err != nil {
		return p, err
	} else if ok {
		p.OS = hostfacts.ParseOSRelease(data)
	}

	if res, err := run("podman", "--version"); err != nil {
		return p, err
	} else if res.ExitCode == 0 {
		p.PodmanFound = true
		fields := strings.Fields(LastLine(res.Stdout))
		if len(fields) > 0 {
			p.PodmanVersion = fields[len(fields)-1]
		}
	}

	if data, ok, err := readFile("/etc/subuid"); err != nil {
		return p, err
	} else if ok {
		p.SubUID = hostfacts.ParseSubIDs(data)
	}
	if data, ok, err := readFile("/etc/subgid"); err != nil {
		return p, err
	} else if ok {
		p.SubGID = hostfacts.ParseSubIDs(data)
	}
	if res, err := run("ls", "-d", "/run/systemd/system"); err != nil {
		return p, err
	} else {
		p.Systemd = res.ExitCode == 0
	}
	if res, err := run("ls", "/var/lib/systemd/linger/"+p.User); err != nil {
		return p, err
	} else {
		p.Linger = res.ExitCode == 0
	}
	if _, ok, err := readFile("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return p, err
	} else {
		p.CgroupV2 = ok
	}
	return p, nil
}

// Probe commands are shaped so that login shell noise printed before them, even without
// a trailing newline, can never merge with the value Kardus reads:
//   - homeCommand prints a throwaway first line, so HOME is always on its own last line.
//   - "id" prints "uid=N(name) ...", matched anywhere in the output.
//   - unameCommand prints "Linux <arch>", and Kardus reads the last field.
var (
	homeCommand  = []string{"env", "KARDUS_PROBE=1", "printenv", "KARDUS_PROBE", "HOME"}
	unameCommand = []string{"uname", "-s", "-m"}
	idPattern    = regexp.MustCompile(`uid=([0-9]+)\(([^)]+)\)`)
)

func lastField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// LastLine returns the last non-empty stdout line. Login shell noise (for example a
// ~/.bashrc echo) always comes before the command output, so one-line answers stay exact.
func LastLine(out []byte) string {
	lines := strings.Split(strings.TrimRight(string(out), "\r\n"), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// FileSection extracts the content of path from "tail -n +1 /dev/null <path>" output.
// tail prints a "==> path <==" header before each file, so login shell noise before
// the first header never mixes with file content.
func FileSection(out []byte, path string) ([]byte, bool) {
	header := "==> " + path + " <==\n"
	idx := strings.LastIndex(string(out), header)
	if idx < 0 {
		return nil, false
	}
	return out[idx+len(header):], true
}

// HomeAndArch returns the remote home directory and Go architecture name, the two facts
// needed to push the host agent.
func HomeAndArch(ctx context.Context, tr transport.Transport, target string) (string, string, error) {
	get := func(args ...string) (string, error) {
		res, err := transport.Output(ctx, tr, target, args, nil)
		if err != nil {
			return "", err
		}
		if res.ExitCode != 0 {
			if res.ExitCode == 255 {
				return "", spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
			}
			return "", spec.PrerequisiteError(fmt.Sprintf("host probe %q failed on %s (exit %d)", strings.Join(args, " "), target, res.ExitCode), nil)
		}
		return LastLine(res.Stdout), nil
	}
	home, err := get(homeCommand...)
	if err != nil {
		return "", "", err
	}
	if !homePattern.MatchString(home) {
		return "", "", spec.PrerequisiteError(fmt.Sprintf("host home directory %q contains unsupported characters", home), nil)
	}
	unameOut, err := get(unameCommand...)
	if err != nil {
		return "", "", err
	}
	uname := lastField(unameOut)
	arch := hostfacts.NormalizeArch(uname)
	if arch == "" {
		return "", "", spec.PrerequisiteError(fmt.Sprintf("unsupported host CPU architecture %q", uname), nil)
	}
	return home, arch, nil
}

// Problem is one failed host prerequisite.
type Problem struct {
	Message string
	// Fixable is true when the bootstrap commands can fix the problem.
	Fixable bool
}

// Assess lists missing host prerequisites (docs/02 sections 8.3 and 8.4).
func Assess(p Probe) []Problem {
	var out []Problem
	if p.Arch == "" {
		out = append(out, Problem{Message: fmt.Sprintf("unsupported CPU architecture %q (need x86_64 or aarch64)", p.UnameArch)})
	}
	switch {
	case !p.PodmanFound:
		out = append(out, Problem{Message: "Podman is not installed", Fixable: true})
	default:
		v, ok := hostfacts.ParseVersion(p.PodmanVersion)
		if !ok || !hostfacts.AtLeast(v, hostfacts.MinPodman) {
			out = append(out, Problem{Message: fmt.Sprintf("Podman %s is below the minimum 4.9", p.PodmanVersion), Fixable: true})
		}
	}
	if !p.CgroupV2 {
		out = append(out, Problem{Message: "host runs cgroup v1; add the kernel boot parameter systemd.unified_cgroup_hierarchy=1 and reboot"})
	}
	if n, _ := hostfacts.SubIDSummary(p.SubUID, p.User, p.UID); n < hostfacts.MinSubIDsHardFloor {
		out = append(out, Problem{Message: fmt.Sprintf("user %s has %d subordinate UIDs in /etc/subuid (need at least %d)", p.User, n, hostfacts.MinSubIDs), Fixable: true})
	}
	if p.Systemd && !p.Linger {
		out = append(out, Problem{Message: fmt.Sprintf("systemd linger is off for %s, so rootless containers stop at SSH logout", p.User), Fixable: true})
	}
	return out
}

// Plan returns the exact per-distro setup commands (docs/02 section 8.3). When the
// distro release cannot install Podman 4.9 from its own repositories, note explains it.
func Plan(p Probe) (cmds [][]string, note string) {
	needPodman := !p.PodmanFound
	if !needPodman {
		v, ok := hostfacts.ParseVersion(p.PodmanVersion)
		needPodman = !ok || !hostfacts.AtLeast(v, hostfacts.MinPodman)
	}
	if needPodman {
		install, n := podmanInstall(p.OS)
		cmds = append(cmds, install...)
		note = n
	}

	if n, _ := hostfacts.SubIDSummary(p.SubUID, p.User, p.UID); n < hostfacts.MinSubIDs {
		first := max(hostfacts.NextFreeSubIDStart(p.SubUID), hostfacts.NextFreeSubIDStart(p.SubGID))
		last := first + hostfacts.MinSubIDs - 1
		r := fmt.Sprintf("%d-%d", first, last)
		cmds = append(cmds, []string{"sudo", "usermod", "--add-subuids", r, "--add-subgids", r, p.User})
	}
	if p.Systemd && !p.Linger {
		cmds = append(cmds, []string{"sudo", "loginctl", "enable-linger", p.User})
	}
	return cmds, note
}

func podmanInstall(osr hostfacts.OSRelease) ([][]string, string) {
	ver, _ := hostfacts.ParseVersion(osr.VersionID)
	apt := [][]string{{"sudo", "apt-get", "update"}, {"sudo", "apt-get", "install", "-y", "podman", "uidmap", "passt"}}
	dnf := [][]string{{"sudo", "dnf", "install", "-y", "podman", "passt"}}
	switch osr.ID {
	case "ubuntu":
		if hostfacts.AtLeast(ver, [3]int{24, 4, 0}) {
			return apt, ""
		}
		return nil, fmt.Sprintf("Ubuntu %s ships Podman below 4.9; install a backport or upstream Podman >= 4.9 manually", osr.VersionID)
	case "debian":
		if hostfacts.AtLeast(ver, [3]int{13, 0, 0}) {
			return apt, ""
		}
		return nil, fmt.Sprintf("Debian %s ships Podman below 4.9; install a backport or upstream Podman >= 4.9 manually", osr.VersionID)
	case "rhel", "rocky", "almalinux":
		if hostfacts.AtLeast(ver, [3]int{9, 0, 0}) {
			return dnf, ""
		}
		return nil, fmt.Sprintf("%s %s is not supported; use release 9 or newer", osr.ID, osr.VersionID)
	case "fedora":
		if hostfacts.AtLeast(ver, [3]int{40, 0, 0}) {
			return dnf, ""
		}
		return nil, fmt.Sprintf("Fedora %s is not supported; use Fedora 40 or newer", osr.VersionID)
	case "arch":
		return [][]string{{"sudo", "pacman", "-S", "--noconfirm", "podman", "passt"}}, ""
	case "alpine":
		return [][]string{{"sudo", "apk", "add", "podman", "shadow-uidmap"}}, "Alpine supports Layer 1 only and needs manual cgroup setup"
	}
	return nil, fmt.Sprintf("no bootstrap recipe for distro %q; install Rootless Podman >= 4.9 manually", osr.ID)
}
