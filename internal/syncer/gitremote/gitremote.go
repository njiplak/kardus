// Package gitremote implements the git-remote-kardus remote helper protocol and safe
// local Git remote configuration (docs/02 section 7.3, docs/04 section 2.2-2.3).
package gitremote

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ilzam.dev/kardus/internal/spec"
)

// RemoteName is the Git remote name configured by "kardus up".
const RemoteName = "kardus"

// Stream is a bidirectional byte stream to git-upload-pack or git-receive-pack inside a box.
type Stream interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Wait() error
	Close() error
}

// ConnectFunc opens a banner-stripped stream to service ("git-upload-pack" or "git-receive-pack")
// inside the resolved box.
type ConnectFunc func(ctx context.Context, boxName, service string) (Stream, error)

// ParseURL extracts the logical box name from a placement-free kardus://<box> remote URL.
func ParseURL(raw string) (string, error) {
	const prefix = "kardus://"
	if !strings.HasPrefix(raw, prefix) {
		return "", spec.UsageError(fmt.Sprintf("invalid kardus git remote URL %q: expected kardus://<box>", raw), nil)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(raw, prefix), "/")
	if strings.Contains(name, "/") {
		return "", spec.UsageError(fmt.Sprintf("invalid kardus git remote URL %q: unexpected path after box name", raw), nil)
	}
	if err := spec.ValidateName("box", name); err != nil {
		return "", err
	}
	return name, nil
}

// Serve implements the Git remote helper "connect" capability protocol on in/out.
func Serve(ctx context.Context, remoteURL string, in io.Reader, out, errOut io.Writer, connect ConnectFunc) error {
	boxName, err := ParseURL(remoteURL)
	if err != nil {
		return err
	}
	br := bufio.NewReader(in)
	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if errors.Is(err, io.EOF) || line != "" {
				return nil
			}
			continue
		}
		switch {
		case trimmed == "capabilities":
			if _, werr := io.WriteString(out, "connect\n\n"); werr != nil {
				return werr
			}
		case strings.HasPrefix(trimmed, "connect "):
			service := strings.TrimSpace(strings.TrimPrefix(trimmed, "connect "))
			if service != "git-upload-pack" && service != "git-receive-pack" {
				return spec.PolicyError(fmt.Sprintf("git remote helper service %q is not allowed", service), nil)
			}
			st, cerr := connect(ctx, boxName, service)
			if cerr != nil {
				return cerr
			}
			defer st.Close()

			// Empty line confirms connection establishment to git before raw pack stream starts.
			if _, werr := io.WriteString(out, "\n"); werr != nil {
				return werr
			}

			inDone := make(chan struct{})
			go func() {
				defer close(inDone)
				_, _ = io.Copy(st.Stdin(), br)
				_ = st.Stdin().Close()
			}()

			_, outErr := io.Copy(out, st.Stdout())
			_ = st.Close()
			waitErr := st.Wait()
			if outErr != nil {
				return outErr
			}
			if waitErr != nil {
				return waitErr
			}
			return nil
		default:
			return spec.UsageError(fmt.Sprintf("unsupported git-remote-kardus command %q", trimmed), nil)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// FetchRefspec returns the branch-prefix-scoped fetch refspec (docs/02 section 7.3).
func FetchRefspec(branchPrefix string) (string, error) {
	p := strings.TrimSpace(branchPrefix)
	if p == "" {
		p = "ai/"
	}
	if strings.ContainsAny(p, " \t\n\r:*?~^\\") || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return "", spec.UsageError(fmt.Sprintf("invalid sync.branch_prefix %q", branchPrefix), nil)
	}
	return fmt.Sprintf("+refs/heads/%s*:refs/remotes/%s/%s*", p, RemoteName, p), nil
}

// ConfigureLocalRemote sets up the local "kardus" Git remote with the placement-free URL
// kardus://<box>, strict branch_prefix fetch refspec, and disabled recursive submodules.
func ConfigureLocalRemote(ctx context.Context, gitRoot, boxName, branchPrefix string) error {
	if err := spec.ValidateName("box", boxName); err != nil {
		return err
	}
	refspec, err := FetchRefspec(branchPrefix)
	if err != nil {
		return err
	}
	remoteURL := "kardus://" + boxName

	if _, err := runGit(ctx, gitRoot, nil, "remote", "get-url", RemoteName); err == nil {
		if _, err := runGit(ctx, gitRoot, nil, "remote", "set-url", RemoteName, remoteURL); err != nil {
			return fmt.Errorf("update git remote %s: %w", RemoteName, err)
		}
	} else {
		if _, err := runGit(ctx, gitRoot, nil, "remote", "add", RemoteName, remoteURL); err != nil {
			return fmt.Errorf("add git remote %s: %w", RemoteName, err)
		}
	}
	// Replace all fetch refspecs on the kardus remote with the strict prefix-scoped refspec.
	if _, err := runGit(ctx, gitRoot, nil, "config", "--replace-all", "remote."+RemoteName+".fetch", refspec); err != nil {
		return fmt.Errorf("configure fetch refspec: %w", err)
	}
	if _, err := runGit(ctx, gitRoot, nil, "config", "remote."+RemoteName+".fetch.recurseSubmodules", "false"); err != nil {
		return fmt.Errorf("disable submodule recursion on remote %s: %w", RemoteName, err)
	}
	return nil
}

// PushHEAD pushes local HEAD to the "kardus" remote with submodule recursion disabled.
// It returns pushed=false without error if the local repository has no commits yet.
func PushHEAD(ctx context.Context, gitRoot, helperBinDir string, extraEnv []string, stderr io.Writer) (bool, error) {
	if _, err := runGit(ctx, gitRoot, nil, "rev-parse", "--verify", "HEAD"); err != nil {
		return false, nil
	}

	env := os.Environ()
	if helperBinDir != "" {
		env = prependPath(env, helperBinDir)
	}
	env = append(env, extraEnv...)

	cmd := exec.CommandContext(ctx, "git", "-C", gitRoot, "-c", "submodule.recurse=false", "push", RemoteName, "HEAD")
	cmd.Env = env
	var errBuf bytes.Buffer
	if stderr != nil {
		cmd.Stderr = io.MultiWriter(stderr, &errBuf)
	} else {
		cmd.Stderr = &errBuf
	}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return false, &spec.Error{
			Code:     spec.ExitGeneral,
			Category: "git_push_failed",
			Message:  fmt.Sprintf("git push %s HEAD failed: %s", RemoteName, msg),
			Err:      err,
		}
	}
	return true, nil
}

// EnsureHelperOnPath ensures a symlink named "git-remote-kardus" pointing at currentExe
// exists in cacheBinDir and returns cacheBinDir for prepending to PATH.
func EnsureHelperOnPath(cacheBinDir, currentExe string) (string, error) {
	if currentExe == "" {
		var err error
		currentExe, err = os.Executable()
		if err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(cacheBinDir, 0o700); err != nil {
		return "", err
	}
	linkPath := filepath.Join(cacheBinDir, "git-remote-kardus")
	if target, err := os.Readlink(linkPath); err == nil && target == currentExe {
		return cacheBinDir, nil
	}
	_ = os.Remove(linkPath)
	if err := os.Symlink(currentExe, linkPath); err != nil {
		return "", err
	}
	return cacheBinDir, nil
}

func runGit(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func prependPath(env []string, dir string) []string {
	out := make([]string, 0, len(env)+1)
	found := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			out = append(out, "PATH="+dir+string(os.PathListSeparator)+strings.TrimPrefix(kv, "PATH="))
			found = true
		} else {
			out = append(out, kv)
		}
	}
	if !found {
		out = append(out, "PATH="+dir)
	}
	return out
}
