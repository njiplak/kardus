package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ilzam.dev/kardus/internal/spec"
)

// SSH is the Layer 1 Transport: the system ssh binary with a Kardus-owned ControlMaster
// socket (docs/04-cli-and-host-protocol.md section 3).
type SSH struct {
	// ControlPath is the ControlMaster socket template, normally xdg.Paths.SSHControlPath().
	ControlPath string
	// ControlPersist keeps the master connection alive between commands (default "10m").
	ControlPersist string
	// Binary is the ssh executable (default "ssh").
	Binary string
	// ExtraArgs are passed to ssh before every other option (for example "-F <config>").
	ExtraArgs []string
	// Verbose prints each ssh command line to Log.
	Verbose bool
	Log     io.Writer
}

// sshStderrTail bounds the stderr kept for error messages.
const sshStderrTail = 64 << 10

// maxSocketPath is the smallest Unix socket path size (sun_path) of the supported
// workstations: 104 bytes on macOS.
const maxSocketPath = 104

// socketFallbackBase holds the short per-user control socket directory (tests replace it).
var socketFallbackBase = "/tmp"

// controlPath returns s.ControlPath when OpenSSH can bind it: the 40-character %C hash and
// the 17-character temporary suffix OpenSSH adds while it creates the master must fit in
// sun_path. A deep XDG_CACHE_HOME falls back to a private directory under /tmp, and to
// "none" (no connection sharing) when that directory is not safe to use.
func (s *SSH) controlPath() string {
	if s.ControlPath == "" || len(strings.ReplaceAll(s.ControlPath, "%C", strings.Repeat("0", 40)))+17 < maxSocketPath {
		return s.ControlPath
	}
	dir := filepath.Join(socketFallbackBase, "kardus-ssh-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "none"
	}
	// Another local user can create the directory first, so use it only when it is ours.
	if !privateDir(dir) {
		return "none"
	}
	return filepath.Join(dir, "%C")
}

// baseArgs builds the ssh options shared by streams, TTYs, and tunnels. Without
// multiplex, the session opens its own connection instead of the ControlMaster one.
func (s *SSH) baseArgs(target Target, multiplex bool) ([]string, error) {
	persist := s.ControlPersist
	if persist == "" {
		persist = "10m"
	}
	args := append([]string{}, s.ExtraArgs...)
	if !multiplex {
		args = append(args, "-o", "ControlMaster=no", "-o", "ControlPath=none")
	} else {
		args = append(args, "-o", "ControlMaster=auto", "-o", "ControlPersist="+persist)
	}
	args = append(args,
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	)
	if cp := s.controlPath(); multiplex && cp != "" {
		if cp != "none" {
			if err := os.MkdirAll(filepath.Dir(cp), 0o700); err != nil {
				return nil, spec.TransportError("create ssh control socket directory", err)
			}
		}
		args = append(args, "-o", "ControlPath="+cp)
	}
	if target.Port != 0 {
		args = append(args, "-p", strconv.Itoa(target.Port))
	}
	return args, nil
}

func (s *SSH) command(ctx context.Context, rawTarget string, flags []string, remoteArgs []string) (*exec.Cmd, error) {
	return s.commandWith(ctx, rawTarget, true, flags, remoteArgs)
}

func (s *SSH) commandWith(ctx context.Context, rawTarget string, multiplex bool, flags []string, remoteArgs []string) (*exec.Cmd, error) {
	target, err := ParseTarget(rawTarget)
	if err != nil {
		return nil, err
	}
	if remoteArgs != nil {
		if err := ValidateRemoteArgs(remoteArgs); err != nil {
			return nil, err
		}
	}
	args, err := s.baseArgs(target, multiplex)
	if err != nil {
		return nil, err
	}
	args = append(args, flags...)
	args = append(args, "--", target.Destination())
	args = append(args, remoteArgs...)

	bin := s.Binary
	if bin == "" {
		bin = "ssh"
	}
	if s.Verbose && s.Log != nil {
		fmt.Fprintf(s.Log, "kardus: exec %s %s\n", bin, strings.Join(args, " "))
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	// Do not wait forever if a background ControlPersist master inherits stdio pipes.
	cmd.WaitDelay = 250 * time.Millisecond
	return cmd, nil
}

// ignoreWaitDelay treats exec.ErrWaitDelay as success: ssh exited 0, and only a helper
// child (such as a ProxyCommand under ControlPersist) still held an I/O pipe open.
func ignoreWaitDelay(err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

// OpenStream runs "ssh -T <target> <remoteArgs...>" with piped stdin and stdout.
func (s *SSH) OpenStream(ctx context.Context, sshTarget string, remoteArgs []string, stderr io.Writer) (Stream, error) {
	cmd, err := s.command(ctx, sshTarget, []string{"-T"}, remoteArgs)
	if err != nil {
		return nil, err
	}
	tail := &tailBuffer{limit: sshStderrTail}
	if stderr != nil {
		cmd.Stderr = io.MultiWriter(stderr, tail)
	} else {
		cmd.Stderr = tail
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, spec.TransportError("open ssh stdin", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, spec.TransportError("open ssh stdout", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, spec.TransportError(fmt.Sprintf("start ssh to %s", sshTarget), err)
	}
	return &sshStream{cmd: cmd, stdin: stdin, stdout: stdout, tail: tail}, nil
}

// RunTTY runs "ssh -t <target> <remoteArgs...>" attached to the given streams and
// returns the remote exit code (255 when ssh itself fails, matching ssh).
func (s *SSH) RunTTY(ctx context.Context, sshTarget string, remoteArgs []string, opts TTYOptions) (int, error) {
	flags := []string{"-t"}
	if opts.ForwardAgent {
		flags = append(flags, "-A")
	} else {
		flags = append(flags, "-o", "ForwardAgent=no")
	}
	// A multiplexed session gets agent forwarding only when the ControlMaster connection
	// itself was opened with it, and Kardus opens that connection without forwarding. So a
	// forwarding session opens its own connection.
	cmd, err := s.commandWith(ctx, sshTarget, !opts.ForwardAgent, flags, remoteArgs)
	if err != nil {
		return 0, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	err = ignoreWaitDelay(cmd.Run())
	if code := ExitCode(err); code >= 0 {
		return code, nil
	}
	return 0, spec.TransportError(fmt.Sprintf("run ssh to %s", sshTarget), err)
}

// ForwardLocal opens 127.0.0.1:<local> -> <remote host>:<remote port> until ctx ends.
func (s *SSH) ForwardLocal(ctx context.Context, sshTarget string, opts TunnelOptions) error {
	if opts.LocalPort < 1 || opts.LocalPort > 65535 || opts.RemotePort < 1 || opts.RemotePort > 65535 {
		return spec.UsageError("tunnel ports must be between 1 and 65535", nil)
	}
	remoteHost := opts.RemoteHost
	if remoteHost == "" {
		remoteHost = "127.0.0.1"
	}
	if !sshHostPattern.MatchString(remoteHost) {
		return spec.UsageError(fmt.Sprintf("invalid tunnel host %q", remoteHost), nil)
	}
	fwd := fmt.Sprintf("127.0.0.1:%d:%s:%d", opts.LocalPort, remoteHost, opts.RemotePort)
	// Through a ControlMaster, "ssh -N -L" hands the forward to the master and exits: the
	// tunnel would outlive kardus expose, and a second bind of the port would "succeed".
	// Its own connection keeps the listener in this process until ctx ends.
	cmd, err := s.commandWith(ctx, sshTarget, false, []string{"-N", "-o", "ExitOnForwardFailure=yes", "-L", fwd}, nil)
	if err != nil {
		return err
	}
	if err := ignoreWaitDelay(cmd.Run()); err != nil && ctx.Err() == nil {
		return transportErr(sshTarget, err)
	}
	return nil
}

func transportErr(target string, err error) error {
	return spec.TransportError(fmt.Sprintf("ssh to %s failed", target), err)
}

type sshStream struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	tail     *tailBuffer
	waitOnce sync.Once
	waitErr  error
	done     atomic.Bool
}

func (s *sshStream) Stdin() io.WriteCloser { return s.stdin }
func (s *sshStream) Stdout() io.Reader     { return s.stdout }
func (s *sshStream) StderrTail() string    { return s.tail.String() }

func (s *sshStream) Wait() error {
	s.waitOnce.Do(func() {
		s.waitErr = ignoreWaitDelay(s.cmd.Wait())
		s.done.Store(true)
	})
	return s.waitErr
}

// Close ends the stream, killing the local ssh client if the remote command still runs.
func (s *sshStream) Close() error {
	_ = s.stdin.Close()
	if !s.done.Load() && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	_ = s.stdout.Close()
	_ = s.Wait()
	return nil
}
