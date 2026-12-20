package transport

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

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

// baseArgs builds the ssh options shared by streams, TTYs, and tunnels.
func (s *SSH) baseArgs(target Target) ([]string, error) {
	persist := s.ControlPersist
	if persist == "" {
		persist = "10m"
	}
	args := append([]string{}, s.ExtraArgs...)
	args = append(args,
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist="+persist,
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	)
	if s.ControlPath != "" {
		if err := os.MkdirAll(filepath.Dir(s.ControlPath), 0o700); err != nil {
			return nil, spec.TransportError("create ssh control socket directory", err)
		}
		args = append(args, "-o", "ControlPath="+s.ControlPath)
	}
	if target.Port != 0 {
		args = append(args, "-p", strconv.Itoa(target.Port))
	}
	return args, nil
}

func (s *SSH) command(ctx context.Context, rawTarget string, flags []string, remoteArgs []string) (*exec.Cmd, error) {
	target, err := ParseTarget(rawTarget)
	if err != nil {
		return nil, err
	}
	if remoteArgs != nil {
		if err := ValidateRemoteArgs(remoteArgs); err != nil {
			return nil, err
		}
	}
	args, err := s.baseArgs(target)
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
	return exec.CommandContext(ctx, bin, args...), nil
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
	cmd, err := s.command(ctx, sshTarget, flags, remoteArgs)
	if err != nil {
		return 0, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	err = cmd.Run()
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
	cmd, err := s.command(ctx, sshTarget, []string{"-N", "-o", "ExitOnForwardFailure=yes", "-L", fwd}, nil)
	if err != nil {
		return err
	}
	if err := cmd.Run(); err != nil && ctx.Err() == nil {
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
	stdout   io.Reader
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
		s.waitErr = s.cmd.Wait()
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
	_ = s.Wait()
	return nil
}
