package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// ExitRunTimeout is the kardus run exit code when --timeout expires, as GNU timeout uses.
const ExitRunTimeout = 124

// defaultMaxOutput bounds each captured stream of kardus run --json.
const defaultMaxOutput = 256 << 10

type runOptions struct {
	timeout   time.Duration
	workdir   string
	maxOutput int
}

func newRunCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var o runOptions
	cmd := &cobra.Command{
		Use:   "run [box] -- <cmd...>",
		Short: "Run a single command inside a box",
		Long: `Run a single command inside a box without a shell or TTY.

kardus run returns the exit code of the command. It returns 124 when --timeout
expires, 125 when the command cannot start, and 255 when the connection drops
while the command runs. With --json it prints one JSON object with the exit code,
the duration, and the captured stdout and stderr.`,
		Example: `  kardus run dev -- npm test
  kardus run dev --timeout 2m -w packages/api -- go test ./...
  kardus run dev --json --max-output 65536 -- make lint`,
		Args: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash < 0 || dash > 1 || dash == len(args) {
				return setupFailure(spec.UsageError("usage: kardus run [box] -- <cmd...>", nil))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			box := ""
			if dash == 1 {
				box = args[0]
			}
			if o.timeout < 0 || o.maxOutput <= 0 {
				return setupFailure(spec.UsageError("--timeout must not be negative and --max-output must be positive", nil))
			}
			if cmd.Flags().Changed("max-output") && !flags.JSON {
				return setupFailure(spec.UsageError("--max-output needs --json", nil))
			}
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return setupFailure(err)
			}
			return a.runRun(cmd.Context(), box, args[dash:], o)
		},
	}
	cmd.Flags().DurationVar(&o.timeout, "timeout", 0, "Stop the command after this duration (for example 90s or 5m) and exit with 124")
	cmd.Flags().StringVarP(&o.workdir, "workdir", "w", "", "Working directory: an absolute path, or a path relative to the box workdir")
	cmd.Flags().IntVar(&o.maxOutput, "max-output", defaultMaxOutput, "With --json, keep at most this many bytes of stdout and of stderr (first and last half)")
	return cmd
}

// setupFailure maps any error before the remote command starts to exit code 125 while
// keeping its category (docs/04-cli-and-host-protocol.md section 6.1).
func setupFailure(err error) error {
	if err == nil {
		return nil
	}
	var se *spec.Error
	if errors.As(err, &se) {
		// Exit code 125 hides a code 3, so keep its needs_human flag explicitly.
		return &spec.Error{Code: spec.ExitRunSetup, Category: se.Category, Message: se.Message, Err: se.Err,
			Reason: se.Reason, Hint: se.Hint, NeedsHuman: se.NeedsHuman || se.Code == spec.ExitPolicyTrust}
	}
	return &spec.Error{Code: spec.ExitRunSetup, Category: "general", Message: err.Error()}
}

// runResult is the --json output of kardus run.
type runResult struct {
	Box        string `json:"box"`
	Host       string `json:"host"`
	Workdir    string `json:"workdir"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
}

// runWorkdir resolves --workdir: an absolute path as is, a relative one under the box workdir.
func runWorkdir(boxWorkdir, flag string) string {
	base := cmp.Or(boxWorkdir, "/workspace")
	if flag == "" {
		return base
	}
	if path.IsAbs(flag) {
		return path.Clean(flag)
	}
	return path.Join(base, flag)
}

// runRun returns the exact remote exit code, 124 when --timeout expires, 125 for setup
// failures, and 255 when the connection drops mid-run.
func (a *app) runRun(ctx context.Context, name string, command []string, o runOptions) error {
	bt, err := a.resolveExistingBox(name)
	if err != nil {
		return setupFailure(err)
	}
	p := a.newPool(bt.lc.Global.Hosts)
	defer p.close()
	loc, err := a.requireExisting(ctx, bt, p)
	if err != nil {
		return setupFailure(err)
	}
	if loc.rec.Status != "running" {
		return setupFailure(boxNotRunning(bt, loc))
	}
	target := loc.rpc.Target()
	p.close()

	runCtx := ctx
	if o.timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	res := runResult{Box: bt.box.Identity.Box, Host: loc.host, Workdir: runWorkdir(bt.box.Workdir, o.workdir)}
	stdout, stderr := a.io.Out, a.io.Err
	var outBuf, errBuf *capBuffer
	if a.flags.JSON {
		outBuf, errBuf = newCapBuffer(o.maxOutput), newCapBuffer(o.maxOutput)
		stdout, stderr = outBuf, errBuf
	}
	start := time.Now()
	// Closing the stream on timeout makes the host agent stop the command's processes
	// (ExecOptions.StopOnCancel), so no process outlives kardus run.
	r, err := a.agentExec(runCtx, target, protocol.ExecRequest{
		Kind: protocol.ExecKindRun, BoxID: bt.id(), Workdir: res.Workdir,
		Command: command, LoadSecrets: true,
	}, a.io.In, stdout, stderr)
	res.DurationMS = time.Since(start).Milliseconds()
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	if ctx.Err() != nil {
		return silentExit(130, "interrupted")
	}
	if err != nil && !timedOut {
		return setupFailure(err)
	}

	res.ExitCode = r.Code
	switch {
	case timedOut:
		res.ExitCode, res.TimedOut = ExitRunTimeout, true
	case r.Code == spec.ExitRunDisconnect || r.Code < 0:
		res.ExitCode = spec.ExitRunDisconnect
		if a.flags.JSON {
			a.warnf("remote result unknown: connection to %s dropped while box %s ran the command", loc.host, bt.box.Identity.Box)
		} else {
			fmt.Fprintf(a.io.Err, "kardus: remote result unknown: connection to %s dropped while box %s ran the command\n", loc.host, bt.box.Identity.Box)
		}
	}
	if a.flags.JSON {
		res.Stdout, res.Stderr = outBuf.String(), errBuf.String()
		res.Truncated = outBuf.Truncated() || errBuf.Truncated()
		if err := a.printJSON(res); err != nil {
			return err
		}
	}
	if timedOut {
		e := &spec.Error{Code: ExitRunTimeout, Category: "remote_exit", Message: fmt.Sprintf("command timed out after %s on box %s; the host agent stopped its processes", o.timeout, bt.box.Identity.Box)}
		e.WithReason(spec.ReasonCommandTimedOut, "pass a longer --timeout, or split the command")
		e.Silent = a.flags.JSON
		return e
	}
	if res.ExitCode == spec.ExitRunDisconnect {
		return silentExit(spec.ExitRunDisconnect, "remote result unknown")
	}
	return silentExit(res.ExitCode, fmt.Sprintf("remote command exited with code %d", res.ExitCode))
}

// capBuffer keeps the first and the last limit/2 bytes of a stream, so a long test
// log still shows how it started and how it ended.
type capBuffer struct {
	mu    sync.Mutex
	limit int
	head  []byte
	tail  []byte
	total int64
}

func newCapBuffer(limit int) *capBuffer { return &capBuffer{limit: limit} }

func (b *capBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	rest := p
	if room := b.limit/2 - len(b.head); room > 0 {
		n := min(room, len(rest))
		b.head = append(b.head, rest[:n]...)
		rest = rest[n:]
	}
	if keep := b.limit - b.limit/2; len(rest) > 0 && keep > 0 {
		b.tail = append(b.tail, rest...)
		if len(b.tail) > 2*keep {
			b.tail = append(b.tail[:0], b.tail[len(b.tail)-keep:]...)
		}
	}
	return len(p), nil
}

// Truncated reports whether the stream was longer than the limit.
func (b *capBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total > int64(b.limit)
}

func (b *capBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	tail := b.tail
	if keep := b.limit - b.limit/2; len(tail) > keep {
		tail = tail[len(tail)-keep:]
	}
	if b.total <= int64(b.limit) {
		return strings.ToValidUTF8(string(b.head)+string(tail), "\uFFFD")
	}
	dropped := b.total - int64(len(b.head)) - int64(len(tail))
	return strings.ToValidUTF8(string(b.head), "\uFFFD") +
		fmt.Sprintf("\n[... kardus: %d bytes truncated ...]\n", dropped) +
		strings.ToValidUTF8(string(tail), "\uFFFD")
}
