package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/syncer/tarstream"
	"ilzam.dev/kardus/internal/xdg"
)

// TmuxSession is the tmux session name "kardus sh" attaches to or creates.
const TmuxSession = "kardus"

// Exec implements "kardus agent exec --req <base64url>". It prints the banner first,
// then runs the request through podman exec argument arrays (never "sh -c" on the host).
// It returns the command exit code, or 125 when setup fails before the command starts.
func Exec(ctx context.Context, d runtime.Driver, req protocol.ExecRequest, stdin io.Reader, stdout, stderr io.Writer) int {
	if _, err := io.WriteString(stdout, protocol.BannerLine+"\n"); err != nil {
		return spec.ExitRunSetup
	}
	code, err := runExec(ctx, d, req, stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "kardus agent: %v\n", err)
		return spec.ExitRunSetup
	}
	return code
}

func runExec(ctx context.Context, d runtime.Driver, req protocol.ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if err := protocol.ValidateBoxID(req.BoxID); err != nil {
		return 0, err
	}
	if req.Workdir != "" && !path.IsAbs(req.Workdir) {
		return 0, spec.UsageError(fmt.Sprintf("workdir %q must be absolute", req.Workdir), nil)
	}
	rec, found, err := d.Inspect(ctx, req.BoxID)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, spec.UsageError(fmt.Sprintf("box %s does not exist on this host", req.BoxID), nil)
	}
	if rec.Status != "running" {
		return 0, spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up first", req.BoxID, rec.Status), nil)
	}

	switch req.Kind {
	case protocol.ExecKindRun:
		if len(req.Command) == 0 {
			return 0, spec.UsageError("run request has no command", nil)
		}
		if paths, perr := xdg.Default(); perr == nil {
			defer (&SessionTracker{Paths: paths}).Acquire(req.BoxID)()
		}
		env, err := loadEnv(ctx, d, req)
		if err != nil {
			return 0, err
		}
		code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: req.Command, TTY: req.TTY, Workdir: req.Workdir, Env: env, StopOnCancel: true,
			Stdin: stdin, Stdout: stdout, Stderr: stderr,
		})
		if err == nil && (code == 126 || code == 127) && req.Workdir != "" && workdirMissing(ctx, d, req.BoxID, req.Workdir) {
			// The OCI runtime reports a failed chdir like a missing command. The command never
			// started, so this is a setup failure (exit 125), not the command's exit code.
			return 0, spec.UsageError(fmt.Sprintf("workdir %s does not exist in box %s", req.Workdir, req.BoxID), nil)
		}
		return code, err

	case protocol.ExecKindShell:
		if paths, perr := xdg.Default(); perr == nil {
			defer (&SessionTracker{Paths: paths}).Acquire(req.BoxID)()
		}
		cmd, err := shellCommand(ctx, d, req, stderr)
		if err != nil {
			return 0, err
		}
		env, err := loadEnv(ctx, d, req)
		if err != nil {
			return 0, err
		}
		var agentSock string
		if req.ForwardAgent {
			var stopRelay func()
			agentSock, stopRelay, err = startAgentRelay(ctx, d, req.BoxID, stderr)
			if err != nil {
				return 0, err
			}
			defer stopRelay()
		}
		return d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: cmd, TTY: req.TTY, Workdir: req.Workdir, Env: env, AgentSocket: agentSock,
			Stdin: stdin, Stdout: stdout, Stderr: stderr,
		})

	case protocol.ExecKindGit:
		return runGitExec(ctx, d, req, stdin, stdout, stderr)

	case protocol.ExecKindTar:
		return runTarExec(ctx, d, req, stdin, stdout, stderr)
	}
	return 0, spec.UsageError(fmt.Sprintf("unknown exec kind %q", req.Kind), nil)
}

// workdirMissing reports whether dir is surely not a directory in the box. It is false
// when the check cannot run, for example in an image without "test".
func workdirMissing(ctx context.Context, d runtime.Driver, id, dir string) bool {
	code, err := d.Exec(ctx, id, runtime.ExecOptions{Command: []string{"test", "-d", dir}, Workdir: "/"})
	return err == nil && code == 1
}

// runGitExec runs git-upload-pack, git-receive-pack, or repository init inside the box.
// Secrets from /run/kardus/env are never loaded for git streams (docs/02 section 6).
func runGitExec(ctx context.Context, d runtime.Driver, req protocol.ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(req.Command) == 0 {
		return 0, spec.UsageError("git exec request has no subcommand", nil)
	}
	workdir := req.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	if code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{
		Command: []string{"/bin/sh", "-c", "command -v git >/dev/null 2>&1"},
	}); err != nil {
		return 0, err
	} else if code != 0 {
		return 0, spec.PrerequisiteError("git is not installed in this box image; install git in the image or use sync.mode: manual", nil)
	}

	switch req.Command[0] {
	case "git-upload-pack", "git-receive-pack":
		if len(req.Command) != 1 {
			return 0, spec.UsageError(fmt.Sprintf("unexpected extra arguments for %s", req.Command[0]), nil)
		}
		return d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: []string{req.Command[0], workdir},
			Stdin:   stdin,
			Stdout:  stdout,
			Stderr:  stderr,
		})
	case "init":
		if len(req.Command) != 1 {
			return 0, spec.UsageError("unexpected extra arguments for git init", nil)
		}
		if code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: []string{"git", "init", workdir},
			Stderr:  stderr,
		}); err != nil || code != 0 {
			return code, err
		}
		return d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: []string{"git", "-C", workdir, "config", "receive.denyCurrentBranch", "updateInstead"},
			Stderr:  stderr,
		})
	default:
		return 0, spec.PolicyError(fmt.Sprintf("git exec command %q is not allowed", req.Command[0]), nil)
	}
}

// runTarExec streams tar archives inside the container namespace under workdir.
// Secrets from /run/kardus/env are never loaded for tar streams (docs/02 section 6),
// and the host agent never reads host volume directories directly (docs/02 section 7.2).
func runTarExec(ctx context.Context, d runtime.Driver, req protocol.ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(req.Command) == 0 {
		return 0, spec.UsageError("tar exec request has no subcommand", nil)
	}
	workdir := req.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	if code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{
		Command: []string{"/bin/sh", "-c", "command -v tar >/dev/null 2>&1"},
	}); err != nil {
		return 0, err
	} else if code != 0 {
		return 0, spec.PrerequisiteError("tar is not installed in this box image; install tar in the image or use sync.mode: git", nil)
	}

	switch req.Command[0] {
	case "push":
		if len(req.Command) != 1 {
			return 0, spec.UsageError("unexpected extra arguments for tar push", nil)
		}
		return d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: []string{"tar", "-xf", "-", "-C", workdir},
			Stdin:   stdin,
			Stdout:  stdout,
			Stderr:  stderr,
		})
	case "pull":
		if len(req.Command) > 2 {
			return 0, spec.UsageError("unexpected extra arguments for tar pull", nil)
		}
		sub := "."
		if len(req.Command) == 2 {
			var err error
			sub, err = tarstream.ValidateSubpath(req.Command[1])
			if err != nil {
				return 0, err
			}
			// A leading "./" stops tar from reading a path such as "--to-command=sh" as an option.
			sub = "./" + sub
		}
		return d.Exec(ctx, req.BoxID, runtime.ExecOptions{
			Command: []string{"tar", "-cf", "-", "-C", workdir, sub},
			Stdout:  stdout,
			Stderr:  stderr,
		})
	default:
		return 0, spec.PolicyError(fmt.Sprintf("tar exec command %q is not allowed", req.Command[0]), nil)
	}
}

// loadEnv reads /run/kardus/env for run and sh requests (docs/02 section 6).
func loadEnv(ctx context.Context, d runtime.Driver, req protocol.ExecRequest) ([]runtime.EnvVar, error) {
	if !req.LoadSecrets {
		return nil, nil
	}
	return d.ReadEnv(ctx, req.BoxID)
}

// startAgentRelay bridges the host's forwarded SSH_AUTH_SOCK into a temporary tmpfs
// Unix socket inside the box container for the duration of a single "kardus sh --forward-agent" session.
func startAgentRelay(ctx context.Context, d runtime.Driver, boxID string, stderr io.Writer) (string, func(), error) {
	hostSock := os.Getenv("SSH_AUTH_SOCK")
	if hostSock == "" {
		return "", nil, spec.PrerequisiteError("SSH_AUTH_SOCK is not set on this host; verify your local SSH agent is running and ssh allows agent forwarding", nil)
	}
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, err
	}
	boxSock := "/run/kardus/ssh-agent-" + hex.EncodeToString(nonce[:]) + ".sock"

	relayCtx, cancel := context.WithCancel(ctx)
	h2cR, h2cW := io.Pipe()
	c2hR, c2hW := io.Pipe()

	boxDone := make(chan struct{})
	go func() {
		defer close(boxDone)
		_, _ = d.Exec(relayCtx, boxID, runtime.ExecOptions{
			Command: []string{runtime.AgentMountPath, "agent", "ssh-relay", "--socket", boxSock},
			Stdin:   h2cR,
			Stdout:  c2hW,
			Stderr:  stderr,
		})
		_ = c2hW.Close()
		_ = h2cR.Close()
	}()

	readyCh := make(chan error, 1)
	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		_ = RunSSHRelayHost(relayCtx, hostSock, c2hR, h2cW, readyCh)
		_ = h2cW.Close()
		_ = c2hR.Close()
	}()

	stop := func() {
		cancel()
		_ = h2cW.Close()
		_ = c2hR.Close()
		<-boxDone
		<-hostDone
	}

	select {
	case err := <-readyCh:
		if err != nil {
			stop()
			return "", nil, spec.PrerequisiteError("start SSH agent relay inside box (recreate the box with kardus up --recreate if created by an older version)", err)
		}
		return boxSock, stop, nil
	case <-time.After(5 * time.Second):
		stop()
		return "", nil, spec.PrerequisiteError("timed out waiting for SSH agent relay inside box", nil)
	case <-ctx.Done():
		stop()
		return "", nil, ctx.Err()
	}
}

// shellCommand attaches to tmux when the image has it and falls back to the shell
// otherwise (docs/04-cli-and-host-protocol.md section 5.4).
func shellCommand(ctx context.Context, d runtime.Driver, req protocol.ExecRequest, stderr io.Writer) ([]string, error) {
	shell := req.Shell
	if shell == "" {
		shell = "/bin/bash"
	}
	if !path.IsAbs(shell) || path.Clean(shell) != shell {
		return nil, spec.UsageError(fmt.Sprintf("shell %q must be a clean absolute path", shell), nil)
	}
	if code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{Command: []string{"test", "-x", shell}}); err != nil {
		return nil, err
	} else if code != 0 && shell != "/bin/sh" {
		fmt.Fprintf(stderr, "kardus: %s is missing in this box image; using /bin/sh\n", shell)
		shell = "/bin/sh"
	}
	code, err := d.Exec(ctx, req.BoxID, runtime.ExecOptions{Command: []string{"tmux", "-V"}})
	if err != nil {
		return nil, err
	}
	if code == 0 {
		return []string{"tmux", "new-session", "-A", "-s", TmuxSession, shell}, nil
	}
	fmt.Fprintf(stderr, "kardus: tmux is not installed in this box image; attaching directly to %s\n", shell)
	return []string{shell}, nil
}
