package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"path/filepath"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/syncer/gitremote"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

// RunGitRemoteHelper handles invocation when the binary is launched as "git-remote-kardus".
// Git passes "<remote-name> <url>" as arguments.
func RunGitRemoteHelper(ctx context.Context, args []string, ioStreams IO) int {
	if ioStreams.In == nil {
		ioStreams = defaultIO()
	}
	if len(args) < 2 {
		fmt.Fprintln(ioStreams.Err, "usage: git-remote-kardus <remote> kardus://<box>")
		return spec.ExitUsageConfig
	}
	remoteURL := args[1]

	a, err := newApp(&GlobalFlags{}, ioStreams)
	if err != nil {
		fmt.Fprintf(ioStreams.Err, "error: %v\n", err)
		return spec.ExitCode(err)
	}

	err = gitremote.Serve(ctx, remoteURL, ioStreams.In, ioStreams.Out, ioStreams.Err, func(ctx context.Context, boxName, service string) (gitremote.Stream, error) {
		return a.openGitStream(ctx, boxName, service)
	})
	if err != nil {
		fmt.Fprintf(ioStreams.Err, "error: %v\n", err)
		return spec.ExitCode(err)
	}
	return spec.ExitOK
}

// bannerStream wraps a transport.Stream after reading and discarding everything up to
// protocol.BannerLine so login shell noise never corrupts the Git pack stream.
type bannerStream struct {
	st transport.Stream
	r  io.Reader
}

func (b *bannerStream) Stdin() io.WriteCloser { return b.st.Stdin() }
func (b *bannerStream) Stdout() io.Reader     { return b.r }
func (b *bannerStream) Wait() error           { return b.st.Wait() }
func (b *bannerStream) Close() error          { return b.st.Close() }

func (a *app) openGitStream(ctx context.Context, boxName, service string) (gitremote.Stream, error) {
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return nil, err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return nil, err
	}
	if loc.rec.Status != "running" {
		return nil, spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up %s first", bt.box.Identity.Box, loc.rec.Status, bt.box.Identity.Box), nil)
	}
	target := loc.rpc.Target()
	p.close()

	enc, err := protocol.EncodeExecRequest(protocol.ExecRequest{
		Kind:        protocol.ExecKindGit,
		BoxID:       bt.id(),
		Workdir:     bt.box.Workdir,
		Command:     []string{service},
		LoadSecrets: false,
	})
	if err != nil {
		return nil, err
	}
	args, err := hostclient.AgentArgs(version.Version, "agent", "exec", "--req", enc)
	if err != nil {
		return nil, err
	}
	st, err := a.tr.OpenStream(ctx, target, args, a.io.Err)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(st.Stdout())
	if _, err := protocol.ReadBanner(br); err != nil {
		_ = st.Close()
		waitErr := st.Wait()
		code := transport.ExitCode(waitErr)
		if code == 127 {
			return nil, &hostclient.AgentMissingError{Target: target, Version: version.Version}
		}
		return nil, spec.TransportError(fmt.Sprintf("git-remote-kardus on %s did not start (exit %d)", target, code), err)
	}
	return &bannerStream{st: st, r: br}, nil
}

// initRemoteGit initializes /workspace as a Git repository with receive.denyCurrentBranch=updateInstead.
func (a *app) initRemoteGit(ctx context.Context, bt *boxTarget, target string) error {
	r, err := a.agentExec(ctx, target, protocol.ExecRequest{
		Kind:        protocol.ExecKindGit,
		BoxID:       bt.id(),
		Workdir:     bt.box.Workdir,
		Command:     []string{"init"},
		LoadSecrets: false,
	}, nil, io.Discard, a.io.Err)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return spec.PrerequisiteError(fmt.Sprintf("initialize git repository in %s:%s failed (exit %d); install git in the box image or use sync.mode: manual", bt.box.Identity.Box, bt.box.Workdir, r.Code), nil)
	}
	return nil
}

// syncOnUp executes Step 3 of docs/04-cli-and-host-protocol.md section 2.3 on newly created boxes.
func (a *app) syncOnUp(ctx context.Context, bt *boxTarget, target string) (warnings []string, err error) {
	switch bt.box.Sync.Mode {
	case "git":
		if bt.box.Identity.Scope != spec.ScopeProject || bt.lc.GitRoot == "" {
			return nil, nil
		}
		if err := a.initRemoteGit(ctx, bt, target); err != nil {
			return nil, err
		}
		if err := gitremote.ConfigureLocalRemote(ctx, bt.lc.GitRoot, bt.box.Identity.Box, bt.box.Sync.BranchPrefix); err != nil {
			return nil, err
		}
		helperDir, hErr := gitremote.EnsureHelperOnPath(filepath.Join(a.paths.CacheHome, "kardus", "bin"), "")
		if hErr != nil {
			helperDir = ""
		}
		var extraEnv []string
		if a.flags.ConfigPath != "" {
			extraEnv = append(extraEnv, "KARDUS_CONFIG="+a.flags.ConfigPath)
		}
		if a.flags.ProjectFile != "" {
			extraEnv = append(extraEnv, "KARDUS_PROJECT_FILE="+a.flags.ProjectFile)
		}
		pushed, err := gitremote.PushHEAD(ctx, bt.lc.GitRoot, helperDir, extraEnv, a.io.Err)
		if err != nil {
			return nil, err
		}
		if !pushed {
			w := "local git repository has no commits yet; run git push kardus HEAD after your first commit"
			a.warnf("%s", w)
			warnings = append(warnings, w)
		}
		return warnings, nil

	case "push-on-up":
		srcDir, err := a.localSyncDir(bt, "")
		if err != nil {
			return nil, err
		}
		if _, err := a.tarPush(ctx, bt, target, srcDir); err != nil {
			return nil, err
		}
		return nil, nil

	default:
		return nil, nil
	}
}
