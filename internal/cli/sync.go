package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/syncer/tarstream"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

func newSyncCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Stream build artifacts between workstation and box /workspace",
	}
	cmd.AddCommand(
		newSyncPushCmd(flags, ioStreams),
		newSyncPullCmd(flags, ioStreams),
	)
	return cmd
}

func newSyncPushCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var srcDir string
	cmd := &cobra.Command{
		Use:   "push [box]",
		Short: "Stream build artifacts or files into /workspace (tar mode; use git push for source code)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runSyncPush(cmd.Context(), firstArg(args), srcDir)
		},
	}
	cmd.Flags().StringVar(&srcDir, "src", "", "Local directory to push (defaults to project directory or current directory)")
	return cmd
}

func newSyncPullCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var destDir string
	cmd := &cobra.Command{
		Use:   "pull [box] [path]",
		Short: "Copy build artifacts from /workspace to the workstation under strict os.Root safety rules",
		Args:  cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			var boxName, remotePath string
			if len(args) >= 1 {
				boxName = args[0]
			}
			if len(args) == 2 {
				remotePath = args[1]
			}
			return a.runSyncPull(cmd.Context(), boxName, remotePath, destDir)
		},
	}
	cmd.Flags().StringVar(&destDir, "dest", "", "Local destination directory (defaults to project directory or current directory)")
	return cmd
}

func (a *app) localSyncDir(bt *boxTarget, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if bt.lc.ProjectDir != "" {
		return bt.lc.ProjectDir, nil
	}
	return os.Getwd()
}

func (a *app) runSyncPush(ctx context.Context, boxName, srcOverride string) error {
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return err
	}
	srcDir, err := a.localSyncDir(bt, srcOverride)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	if loc.rec.Status != "running" {
		return spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up %s first", bt.box.Identity.Box, loc.rec.Status, bt.box.Identity.Box), nil)
	}
	target := loc.rpc.Target()
	p.close()

	stats, err := a.tarPush(ctx, bt, target, srcDir)
	if err != nil {
		return err
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{
			"box":     bt.box.Identity.Box,
			"host":    loc.host,
			"src":     srcDir,
			"files":   stats.Files,
			"bytes":   stats.Bytes,
			"skipped": stats.Skipped,
		})
	}
	fmt.Fprintf(a.io.Out, "Pushed %d file(s) (%d bytes) from %s to %s:%s\n", stats.Files, stats.Bytes, srcDir, bt.box.Identity.Box, bt.box.Workdir)
	return nil
}

// pushSkipFiles lists workstation files that tar sync never sends into a box, even when
// they sit inside srcDir: the kardus.local.yml override and the resolved env_file. Secrets
// reach a box only through /run/kardus/env on tmpfs (docs/02 section 6), never /workspace.
func pushSkipFiles(bt *boxTarget, srcDir string) []string {
	skip := []string{filepath.Join(srcDir, "kardus.local.yml")}
	if bt.lc.LocalPath != "" {
		skip = append(skip, bt.lc.LocalPath)
	}
	if p := envFilePath(bt); p != "" {
		skip = append(skip, p)
	}
	return skip
}

// envFilePath resolves the box env_file the same way collectEnv loads it.
func envFilePath(bt *boxTarget) string {
	if bt.box.EnvFile == "" {
		return ""
	}
	if filepath.IsAbs(bt.box.EnvFile) {
		return bt.box.EnvFile
	}
	base := bt.lc.ProjectDir
	if bt.box.Identity.Scope == spec.ScopeGlobal || base == "" {
		base = filepath.Dir(bt.lc.GlobalPath)
	}
	return filepath.Join(base, bt.box.EnvFile)
}

// tarPush streams srcDir into the running box via agent exec (LoadSecrets: false).
func (a *app) tarPush(ctx context.Context, bt *boxTarget, target, srcDir string) (tarstream.ArchiveStats, error) {
	enc, err := protocol.EncodeExecRequest(protocol.ExecRequest{
		Kind:        protocol.ExecKindTar,
		BoxID:       bt.id(),
		Workdir:     bt.box.Workdir,
		Command:     []string{"push"},
		LoadSecrets: false,
	})
	if err != nil {
		return tarstream.ArchiveStats{}, err
	}
	args, err := hostclient.AgentArgs(version.Version, "agent", "exec", "--req", enc)
	if err != nil {
		return tarstream.ArchiveStats{}, err
	}
	st, err := a.tr.OpenStream(ctx, target, args, a.io.Err)
	if err != nil {
		return tarstream.ArchiveStats{}, err
	}
	defer st.Close()

	pr, pw := io.Pipe()
	type archiveResult struct {
		stats tarstream.ArchiveStats
		err   error
	}
	archCh := make(chan archiveResult, 1)
	go func() {
		stats, archErr := tarstream.Archive(srcDir, bt.box.Sync.Exclude, pushSkipFiles(bt, srcDir), pw)
		_ = pw.CloseWithError(archErr)
		archCh <- archiveResult{stats: stats, err: archErr}
	}()

	copyCh := make(chan error, 1)
	go func() {
		_, cpErr := io.Copy(st.Stdin(), pr)
		_ = pr.Close()
		_ = st.Stdin().Close()
		copyCh <- cpErr
	}()

	r := bufio.NewReader(st.Stdout())
	if _, err := protocol.ReadBanner(r); err != nil {
		_ = st.Close()
		waitErr := st.Wait()
		code := transport.ExitCode(waitErr)
		if code == 127 {
			return tarstream.ArchiveStats{}, &hostclient.AgentMissingError{Target: target, Version: version.Version}
		}
		return tarstream.ArchiveStats{}, spec.TransportError(fmt.Sprintf("tar sync push on %s did not start (exit %d)", target, code), err)
	}
	_, _ = io.Copy(io.Discard, r)
	waitErr := st.Wait()
	archRes := <-archCh
	<-copyCh

	if archRes.err != nil {
		return archRes.stats, fmt.Errorf("archive %s: %w", srcDir, archRes.err)
	}
	if code := transport.ExitCode(waitErr); code != 0 {
		return archRes.stats, &spec.Error{
			Code:     spec.ExitGeneral,
			Category: "sync_failed",
			Message:  fmt.Sprintf("tar sync push failed on box %s (exit %d)", bt.box.Identity.Box, code),
		}
	}
	return archRes.stats, nil
}

func (a *app) runSyncPull(ctx context.Context, boxName, remotePath, destOverride string) error {
	sub, err := tarstream.ValidateSubpath(remotePath)
	if err != nil {
		return err
	}
	bt, err := a.resolveExistingBox(boxName)
	if err != nil {
		return err
	}
	destDir, err := a.localSyncDir(bt, destOverride)
	if err != nil {
		return err
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return err
	}
	if loc.rec.Status != "running" {
		return spec.UsageError(fmt.Sprintf("box %s is %s; run kardus up %s first", bt.box.Identity.Box, loc.rec.Status, bt.box.Identity.Box), nil)
	}
	target := loc.rpc.Target()
	p.close()

	enc, err := protocol.EncodeExecRequest(protocol.ExecRequest{
		Kind:        protocol.ExecKindTar,
		BoxID:       bt.id(),
		Workdir:     bt.box.Workdir,
		Command:     []string{"pull", sub},
		LoadSecrets: false,
	})
	if err != nil {
		return err
	}
	args, err := hostclient.AgentArgs(version.Version, "agent", "exec", "--req", enc)
	if err != nil {
		return err
	}
	st, err := a.tr.OpenStream(ctx, target, args, a.io.Err)
	if err != nil {
		return err
	}
	defer st.Close()
	_ = st.Stdin().Close()

	r := bufio.NewReader(st.Stdout())
	if _, err := protocol.ReadBanner(r); err != nil {
		waitErr := st.Wait()
		code := transport.ExitCode(waitErr)
		if code == 127 {
			return &hostclient.AgentMissingError{Target: target, Version: version.Version}
		}
		return spec.TransportError(fmt.Sprintf("tar sync pull on %s did not start (exit %d)", target, code), err)
	}

	stats, extractErr := tarstream.Extract(r, destDir, tarstream.ExtractOptions{})
	if extractErr != nil {
		_ = st.Close()
		return extractErr
	}
	if code := transport.ExitCode(st.Wait()); code != 0 {
		return &spec.Error{
			Code:     spec.ExitGeneral,
			Category: "sync_failed",
			Message:  fmt.Sprintf("tar sync pull failed on box %s (exit %d)", bt.box.Identity.Box, code),
		}
	}
	for _, skipped := range stats.SkippedSymlinks {
		a.warnf("skipped escaping symlink %q during sync pull", skipped)
	}
	for _, skipped := range stats.SkippedPaths {
		a.warnf("skipped protected workstation path %q during sync pull", skipped)
	}
	if a.flags.JSON {
		return a.printJSON(map[string]any{
			"box":              bt.box.Identity.Box,
			"host":             loc.host,
			"path":             sub,
			"dest":             destDir,
			"files":            stats.Files,
			"dirs":             stats.Dirs,
			"symlinks":         stats.Symlinks,
			"bytes":            stats.Bytes,
			"skipped_symlinks": stats.SkippedSymlinks,
			"skipped_paths":    stats.SkippedPaths,
		})
	}
	fmt.Fprintf(a.io.Out, "Pulled %d file(s) (%d bytes) from %s:%s into %s\n", stats.Files, stats.Bytes, bt.box.Identity.Box, sub, destDir)
	return nil
}
