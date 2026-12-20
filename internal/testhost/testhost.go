// Package testhost is an in-process fake Linux host for tests. It implements
// transport.Transport by running the real host agent code (agent.ServeStdio and
// agent.Exec) over pipes against an in-memory runtime driver, and it emulates the
// handful of POSIX commands the CLI probe and push-bootstrap use.
package testhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"

	"ilzam.dev/kardus/internal/agent"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime/runtimetest"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/xdg"
)

// Host is one fake Linux host.
type Host struct {
	mu sync.Mutex

	Driver *runtimetest.Driver
	Paths  xdg.Paths
	Info   protocol.HostInfo
	Stats  protocol.HostStats
	Daemon bool

	// Noise is written to stdout before every remote command, like a noisy ~/.bashrc
	// (without a trailing newline, so the banner shares its line).
	Noise string
	// Unreachable makes every command fail like ssh (exit 255).
	Unreachable bool
	// DropExec makes agent exec end with exit 255 after the banner (mid-run disconnect).
	DropExec bool
	// CorruptUpload flips one byte of every dd upload (SHA-256 mismatch).
	CorruptUpload bool

	Home      string
	User      string
	UID       string
	Uname     string
	OSRelease string
	Podman    string // "" means podman is not installed
	SubUID    string
	Systemd   bool
	Linger    bool
	CgroupV2  bool

	Files     map[string][]byte
	Installed map[string]bool // host agent versions
	Commands  [][]string      // every remote command, in order
	TTYCalls  [][]string
	Tunnels   []transport.TunnelOptions
}

// New returns a ready Layer 1 host with Podman 5.2, subuids, linger, and cgroup v2.
func New(stateDir string) *Host {
	h := &Host{
		Driver:    runtimetest.New(),
		Paths:     xdg.Paths{StateHome: stateDir},
		Home:      "/home/dev",
		User:      "dev",
		UID:       "1000",
		Uname:     "x86_64",
		OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		Podman:    "5.2.1",
		SubUID:    "dev:100000:655360\n",
		Systemd:   true,
		Linger:    true,
		CgroupV2:  true,
		Files:     map[string][]byte{},
		Installed: map[string]bool{},
	}
	h.Info = protocol.HostInfo{
		User: "dev", OSID: "ubuntu", OSVersion: "24.04", Arch: "amd64", PodmanVersion: "5.2.1",
		Rootless: true, SubUIDCount: 655360, SubGIDCount: 655360, Systemd: true, Linger: true,
		CgroupVersion: 2, CgroupControllers: []string{"cpu", "memory", "pids"},
		InotifyMaxUserWatches: 524288, InotifyMaxUserInstances: 512, SELinux: "disabled",
	}
	h.Stats = protocol.HostStats{
		TotalCPUs: 8, FreeCPUs: 6, TotalRAMBytes: 16 << 30, FreeRAMBytes: 12 << 30,
		TotalDiskBytes: 100 << 30, FreeDiskBytes: 80 << 30,
	}
	return h
}

// Calls returns a copy of the recorded remote commands.
func (h *Host) Calls() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([][]string, len(h.Commands))
	copy(out, h.Commands)
	return out
}

// Transport routes ssh targets to fake hosts.
type Transport struct {
	Hosts map[string]*Host
}

func (t *Transport) host(target string) (*Host, error) {
	if _, err := transport.ParseTarget(target); err != nil {
		return nil, err
	}
	h, ok := t.Hosts[target]
	if !ok {
		return nil, fmt.Errorf("testhost: no fake host for %q", target)
	}
	return h, nil
}

// OpenStream runs a remote command in-process.
func (t *Transport) OpenStream(ctx context.Context, target string, args []string, stderr io.Writer) (transport.Stream, error) {
	h, err := t.host(target)
	if err != nil {
		return nil, err
	}
	if err := transport.ValidateRemoteArgs(args); err != nil {
		return nil, err
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &stream{inW: inW, outR: outR, done: make(chan struct{})}
	var errOut io.Writer = &s.tail
	if stderr != nil {
		errOut = io.MultiWriter(stderr, &s.tail)
	}
	go func() {
		s.code = h.run(ctx, args, inR, outW, errOut)
		_ = outW.Close()
		_ = inR.Close()
		close(s.done)
	}()
	return s, nil
}

// RunTTY runs agent exec or a bootstrap command in-process.
func (t *Transport) RunTTY(ctx context.Context, target string, args []string, opts transport.TTYOptions) (int, error) {
	h, err := t.host(target)
	if err != nil {
		return 0, err
	}
	if err := transport.ValidateRemoteArgs(args); err != nil {
		return 0, err
	}
	h.mu.Lock()
	h.TTYCalls = append(h.TTYCalls, args)
	h.mu.Unlock()
	if !h.isAgent(args) {
		h.applyBootstrap(args)
		return 0, nil
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	return h.run(ctx, args, stdin, opts.Stdout, opts.Stderr), nil
}

// ForwardLocal records the requested SSH local tunnel for tests.
func (t *Transport) ForwardLocal(ctx context.Context, target string, opts transport.TunnelOptions) error {
	h, err := t.host(target)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.Tunnels = append(h.Tunnels, opts)
	h.mu.Unlock()
	return nil
}

type stream struct {
	inW  *io.PipeWriter
	outR *io.PipeReader
	tail bytes.Buffer
	done chan struct{}
	code int
}

type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func (s *stream) Stdin() io.WriteCloser { return s.inW }
func (s *stream) Stdout() io.Reader     { return s.outR }
func (s *stream) StderrTail() string    { <-s.done; return s.tail.String() }
func (s *stream) Wait() error {
	<-s.done
	if s.code != 0 {
		return exitErr(s.code)
	}
	return nil
}
func (s *stream) Close() error {
	_ = s.inW.Close()
	_ = s.outR.Close()
	return nil
}

func (h *Host) isAgent(args []string) bool {
	return strings.HasPrefix(args[0], "~/.local/share/kardus/agent/")
}

func (h *Host) run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	h.mu.Lock()
	h.Commands = append(h.Commands, args)
	unreachable, noise := h.Unreachable, h.Noise
	h.mu.Unlock()
	if unreachable {
		fmt.Fprintln(stderr, "ssh: connect to host fake port 22: Connection refused")
		return 255
	}
	if noise != "" {
		_, _ = io.WriteString(stdout, noise)
	}
	if h.isAgent(args) {
		return h.runAgent(ctx, args, stdin, stdout, stderr)
	}
	return h.runShell(args, stdin, stdout, stderr)
}

func (h *Host) runAgent(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ver := strings.TrimSuffix(strings.TrimPrefix(args[0], "~/.local/share/kardus/agent/"), "/kardus")
	h.mu.Lock()
	installed := h.Installed[ver]
	h.mu.Unlock()
	if !installed {
		fmt.Fprintf(stderr, "bash: %s: No such file or directory\n", args[0])
		return 127
	}
	switch {
	case len(args) == 3 && args[1] == "agent" && args[2] == "stdio":
		h.mu.Lock()
		isDaemon := h.Daemon
		h.mu.Unlock()
		handler := &agent.Handler{
			Driver:    h.Driver,
			State:     &agent.StateStore{Paths: h.Paths},
			Prewarmer: &agent.Prewarmer{Paths: h.Paths, Driver: h.Driver},
			Daemon:    isDaemon,
			HostInfo: func(context.Context) (protocol.HostInfo, error) {
				h.mu.Lock()
				defer h.mu.Unlock()
				info := h.Info
				info.MissingFirewall = h.Driver.MissingFirewall
				return info, nil
			},
			HostStats: func(context.Context) (protocol.HostStats, error) {
				h.mu.Lock()
				defer h.mu.Unlock()
				st := h.Stats
				st.ActiveBoxes = len(h.Driver.Boxes)
				return st, nil
			},
		}
		if err := agent.ServeStdio(ctx, stdin, stdout, handler); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case len(args) == 5 && args[1] == "agent" && args[2] == "exec" && args[3] == "--req":
		req, err := protocol.DecodeExecRequest(args[4])
		if err != nil {
			_, _ = io.WriteString(stdout, protocol.BannerLine+"\n")
			fmt.Fprintln(stderr, err)
			return 125
		}
		code := agent.Exec(ctx, h.Driver, req, stdin, stdout, stderr)
		h.mu.Lock()
		drop := h.DropExec
		h.mu.Unlock()
		if drop {
			return 255
		}
		return code
	}
	fmt.Fprintf(stderr, "kardus: unknown agent command %v\n", args[1:])
	return 2
}

func (h *Host) runShell(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	file := func(p string) (int, bool) {
		data, ok := h.Files[p]
		if !ok {
			fmt.Fprintf(stderr, "cat: %s: No such file or directory\n", p)
			return 1, false
		}
		_, _ = stdout.Write(data)
		return 0, true
	}
	switch strings.Join(args, " ") {
	case "env KARDUS_PROBE=1 printenv KARDUS_PROBE HOME":
		fmt.Fprintf(stdout, "1\n%s\n", h.Home)
		return 0
	case "id":
		fmt.Fprintf(stdout, "uid=%s(%s) gid=%s(%s) groups=%s(%s)\n", h.UID, h.User, h.UID, h.User, h.UID, h.User)
		return 0
	case "uname -s -m":
		fmt.Fprintf(stdout, "Linux %s\n", h.Uname)
		return 0
	case "podman --version":
		if h.Podman == "" {
			fmt.Fprintln(stderr, "bash: podman: command not found")
			return 127
		}
		fmt.Fprintf(stdout, "podman version %s\n", h.Podman)
		return 0
	case "ls -d /run/systemd/system":
		return boolCode(h.Systemd)
	case "ls /var/lib/systemd/linger/" + h.User:
		return boolCode(h.Linger)
	}

	if len(args) == 5 && args[0] == "tail" && args[3] == "/dev/null" {
		fmt.Fprint(stdout, "==> /dev/null <==\n\n")
		var data []byte
		switch p := args[4]; p {
		case "/etc/os-release":
			data = []byte(h.OSRelease)
		case "/etc/subuid", "/etc/subgid":
			data = []byte(h.SubUID)
		case "/sys/fs/cgroup/cgroup.controllers":
			if h.CgroupV2 {
				data = []byte("cpu memory pids\n")
			}
		default:
			data = h.Files[p]
		}
		if data == nil {
			fmt.Fprintf(stderr, "tail: cannot open '%s' for reading: No such file or directory\n", args[4])
			return 1
		}
		fmt.Fprintf(stdout, "==> %s <==\n", args[4])
		_, _ = stdout.Write(data)
		return 0
	}

	switch args[0] {
	case "cat":
		code, _ := file(args[1])
		return code
	case "ls":
		if len(args) == 4 && args[1] == "-1" && args[2] == "/dev/null" {
			agentRoot := h.Home + "/.local/share/kardus/agent"
			if args[3] == agentRoot {
				fmt.Fprintf(stdout, "/dev/null\n\n%s:\n", agentRoot)
				for ver := range h.Installed {
					fmt.Fprintln(stdout, ver)
				}
				return 0
			}
		}
		if _, ok := h.Files[args[len(args)-1]]; ok {
			return 0
		}
		return 2
	case "mkdir", "chmod":
		return 0
	case "systemctl":
		if len(args) >= 3 && args[1] == "--user" && (args[2] == "enable" || args[2] == "restart") {
			h.Daemon = true
		}
		return 0
	case "dd":
		data, _ := io.ReadAll(stdin)
		if h.CorruptUpload && len(data) > 0 {
			data = append([]byte{}, data...)
			data[0] ^= 0xff
		}
		h.Files[strings.TrimPrefix(args[1], "of=")] = data
		return 0
	case "sha256sum":
		for _, p := range args[1:] {
			data, ok := h.Files[p]
			if p == "/dev/null" {
				data, ok = nil, true
			}
			if !ok {
				return 1
			}
			sum := sha256.Sum256(data)
			fmt.Fprintf(stdout, "%s  %s\n", hex.EncodeToString(sum[:]), p)
		}
		return 0
	case "ln":
		src, dst := args[1], args[2]
		if _, exists := h.Files[dst]; exists {
			fmt.Fprintf(stderr, "ln: %s: File exists\n", dst)
			return 1
		}
		h.Files[dst] = h.Files[src]
		prefix := h.Home + "/.local/share/kardus/agent/"
		if strings.HasPrefix(dst, prefix) && path.Base(dst) == "kardus" {
			h.Installed[path.Base(path.Dir(dst))] = true
		}
		return 0
	case "rm":
		targetPath := args[len(args)-1]
		delete(h.Files, targetPath)
		prefix := h.Home + "/.local/share/kardus/agent/"
		if strings.HasPrefix(targetPath, prefix) {
			ver := strings.Trim(strings.TrimPrefix(targetPath, prefix), "/")
			if ver != "" && !strings.Contains(ver, "/") {
				delete(h.Installed, ver)
				delete(h.Files, targetPath+"/kardus")
			}
		}
		return 0
	}
	fmt.Fprintf(stderr, "bash: %s: command not found\n", args[0])
	return 127
}

// applyBootstrap emulates the effect of the sudo setup commands.
func (h *Host) applyBootstrap(args []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cmd := strings.Join(args, " ")
	switch {
	case strings.Contains(cmd, "install -y podman"):
		h.Podman = "4.9.3"
	case strings.Contains(cmd, "enable-linger"):
		h.Linger = true
	case strings.Contains(cmd, "usermod --add-subuids"):
		h.SubUID += h.User + ":200000:655360\n"
	}
}

// InstallAgent marks a host agent version as installed.
func (h *Host) InstallAgent(ver string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Installed[ver] = true
	h.Files[h.Home+"/.local/share/kardus/agent/"+ver+"/kardus"] = []byte("agent")
}

func boolCode(ok bool) int {
	if ok {
		return 0
	}
	return 1
}
