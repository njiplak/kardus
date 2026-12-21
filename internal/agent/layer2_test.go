package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime/runtimetest"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
	"ilzam.dev/kardus/internal/xdg"
)

type halfClosePipe struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newHalfClosePair() (net.Conn, net.Conn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &halfClosePipe{r: r1, w: w2}, &halfClosePipe{r: r2, w: w1}
}

func (p *halfClosePipe) Read(b []byte) (int, error)         { return p.r.Read(b) }
func (p *halfClosePipe) Write(b []byte) (int, error)        { return p.w.Write(b) }
func (p *halfClosePipe) CloseWrite() error                  { return p.w.Close() }
func (p *halfClosePipe) Close() error                       { _ = p.w.Close(); return p.r.Close() }
func (p *halfClosePipe) LocalAddr() net.Addr                { return &net.UnixAddr{Name: "mem", Net: "unix"} }
func (p *halfClosePipe) RemoteAddr() net.Addr               { return &net.UnixAddr{Name: "mem", Net: "unix"} }
func (p *halfClosePipe) SetDeadline(time.Time) error        { return nil }
func (p *halfClosePipe) SetReadDeadline(time.Time) error    { return nil }
func (p *halfClosePipe) SetWriteDeadline(time.Time) error   { return nil }

func TestDaemonProxyAndHelloFlag(t *testing.T) {
	drv := runtimetest.New()
	state := &StateStore{Paths: xdg.Paths{StateHome: t.TempDir()}}
	h := &Handler{
		Driver: drv,
		State:  state,
		HostStats: func(context.Context) (protocol.HostStats, error) {
			return protocol.HostStats{TotalCPUs: 8, FreeCPUs: 6, TotalRAMBytes: 16 << 30, FreeRAMBytes: 12 << 30}, nil
		},
	}

	srvConn, cliConn := newHalfClosePair()
	ln := newPipeListener(srvConn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	daemonDone := make(chan error, 1)
	go func() { daemonDone <- serveDaemonListener(ctx, ln, h) }()

	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"agent.hello","params":{"cli_version":"0.1.0","protocol":{"min":1,"max":1}}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"host.stats","params":{}}` + "\n",
	)
	var out bytes.Buffer
	if err := proxyStdioConn(ctx, cliConn, in, &out); err != nil {
		t.Fatalf("proxyStdioConn: %v", err)
	}
	cancel()
	<-daemonDone

	br := bufio.NewReader(&out)
	banner, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(banner) != protocol.BannerLine {
		t.Fatalf("banner = (%q, %v), want %q", banner, err, protocol.BannerLine)
	}

	dec := json.NewDecoder(br)
	var r1, r2 protocol.Response
	if err := dec.Decode(&r1); err != nil {
		t.Fatalf("decode hello: %v", err)
	}
	var hello protocol.HelloResult
	if err := json.Unmarshal(r1.Result, &hello); err != nil || !hello.Daemon || hello.AgentVersion != version.Version {
		t.Fatalf("hello result = (%+v, %v), want Daemon=true", hello, err)
	}
	if err := dec.Decode(&r2); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	var stats protocol.HostStats
	if err := json.Unmarshal(r2.Result, &stats); err != nil || stats.TotalCPUs != 8 || stats.FreeCPUs != 6 {
		t.Fatalf("stats result = (%+v, %v)", stats, err)
	}
}

func TestIdleReaperRequiresAllThreeConditionsAndOptIn(t *testing.T) {
	ctx := context.Background()
	drv := runtimetest.New()
	paths := xdg.Paths{StateHome: t.TempDir()}
	state := &StateStore{Paths: paths}
	sessions := &SessionTracker{Paths: paths}

	makeRunningBox := func(boxName, idleTimeout string) string {
		t.Helper()
		p := protocol.BoxCreateParams{
			Scope: spec.ScopeProject, Owner: "ilzam", Project: "p", ProjectID: "github.com/a/b",
			Box: boxName, Image: "alpine:3.20", SpecHash: "1234567890ab",
			CPUs: 1, Memory: "1g", PIDsLimit: 128, ShmSize: "64m",
			Network: protocol.NetworkParams{Mode: spec.NetworkBridge, BlockMetadata: true, BlockPrivate: true},
		}
		cr, err := drv.Create(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := drv.Start(ctx, cr.ID, p.Network); err != nil {
			t.Fatal(err)
		}
		if err := state.Save(cr.ID, protocol.BoxState{IdleTimeout: idleTimeout}); err != nil {
			t.Fatal(err)
		}
		return cr.ID
	}

	neverID := makeRunningBox("keep", "0")
	reapID := makeRunningBox("idle", "30m")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	reaper := &IdleReaper{
		Driver:   drv,
		State:    state,
		Sessions: sessions,
		Now:      func() time.Time { return now },
	}

	// Condition 1 fails: tmux client attached -> must not reap.
	drv.Boxes[reapID].TmuxClients = 1
	drv.Boxes[reapID].Processes = []string{"catatonit", "sleep", "tmux: server", "bash"}
	if got, err := reaper.Sweep(ctx); err != nil || len(got) != 0 {
		t.Fatalf("reaped with tmux client: %v %v", got, err)
	}
	now = now.Add(40 * time.Minute)
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped with tmux client after 40m: %v", got)
	}
	drv.Boxes[reapID].TmuxClients = 0

	// Condition 2 fails: active kardus sh/run session -> must not reap.
	release := sessions.Acquire(reapID)
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped with active exec session: %v", got)
	}
	now = now.Add(40 * time.Minute)
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped with active exec session after 40m: %v", got)
	}
	release()

	// Condition 3 fails: active workload process (go test / claude) -> must not reap.
	drv.Boxes[reapID].Processes = []string{"catatonit", "sleep", "bash", "claude"}
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped with active workload: %v", got)
	}
	now = now.Add(40 * time.Minute)
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped with active workload after 40m: %v", got)
	}

	// Real "podman top <id> comm" output of an idle box without tmux is idle too, and no
	// tmux probe runs for it.
	if !reaper.isBoxIdle(ctx, neverID) {
		t.Fatal("box with only catatonit and sleep is not idle")
	}
	drv.Boxes[reapID].Processes = []string{"podman-init", "sleep"}
	drv.Boxes[reapID].TmuxClients = 1 // would block reaping if the probe ran
	if !reaper.isBoxIdle(ctx, reapID) {
		t.Fatal("box with podman-init and sleep is not idle")
	}
	drv.Boxes[reapID].TmuxClients = 0

	// All 3 conditions hold: starts idle timer at now.
	drv.Boxes[reapID].Processes = []string{"catatonit", "sleep", "tmux: server", "-bash"}
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped immediately at t=0: %v", got)
	}
	// Still under 30m -> keep running.
	now = now.Add(29 * time.Minute)
	if got, _ := reaper.Sweep(ctx); len(got) != 0 {
		t.Fatalf("reaped early at 29m: %v", got)
	}
	// At 30m -> reap idle box, leave idle_timeout=0 box running.
	now = now.Add(1 * time.Minute)
	reaped, err := reaper.Sweep(ctx)
	if err != nil || len(reaped) != 1 || reaped[0] != reapID {
		t.Fatalf("expected [%s] reaped at 30m, got %v (err=%v)", reapID, reaped, err)
	}
	if drv.Boxes[reapID].Record.Status != "exited" {
		t.Fatalf("reaped box status = %q, want exited", drv.Boxes[reapID].Record.Status)
	}
	if drv.Boxes[neverID].Record.Status != "running" {
		t.Fatalf("opt-out box (idle_timeout=0) was unexpectedly stopped: %q", drv.Boxes[neverID].Record.Status)
	}
}

func TestStatsCollectorAndPrewarmer(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("proc/loadavg", "1.50 1.20 0.90 1/200 1234\n")
	mustWrite("proc/meminfo", "MemTotal:       16777216 kB\nMemFree:         2000000 kB\nMemAvailable:   12582912 kB\n")
	mustWrite("etc/cdi/nvidia.yaml", "kind: nvidia.com/gpu\n")

	drv := runtimetest.New()
	st, err := StatsCollector{
		Root:     root,
		DiskPath: root,
		Driver:   drv,
		NumCPU:   func() int { return 8 },
	}.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if st.TotalCPUs != 8 || st.FreeCPUs != 6.5 || st.TotalRAMBytes != 16<<30 || st.FreeRAMBytes != 12<<30 || st.GPUCount != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	pw := &Prewarmer{Paths: xdg.Paths{StateHome: t.TempDir()}, Driver: drv}
	queued, err := pw.Register([]string{"ghcr.io/ilzam/kardus-base:latest", "alpine:3.20", "alpine:3.20"}, false)
	if err != nil || len(queued) != 2 {
		t.Fatalf("Prewarmer.Register = (%v, %v), want 2 unique images", queued, err)
	}
	pw.PullAll(context.Background())
	if len(drv.PulledImages) != 2 {
		t.Fatalf("PulledImages = %v, want 2 pulls", drv.PulledImages)
	}

	// Merging keeps earlier images; replace drops the images of removed templates.
	if queued, _ = pw.Register([]string{"busybox:1.36"}, false); len(queued) != 3 {
		t.Fatalf("merge = %v, want 3 images", queued)
	}
	if queued, err = pw.Register([]string{"alpine:3.20"}, true); err != nil || len(queued) != 1 || queued[0] != "docker.io/library/alpine:3.20" {
		t.Fatalf("replace = (%v, %v), want only alpine", queued, err)
	}
	if queued, _ = pw.Register(nil, true); len(queued) != 0 {
		t.Fatalf("replace with no images = %v, want none", queued)
	}
	drv.PulledImages = nil
	pw.PullAll(context.Background())
	if len(drv.PulledImages) != 0 {
		t.Fatalf("an emptied pre-warm list still pulled %v", drv.PulledImages)
	}
}

type blockingPullDriver struct {
	*runtimetest.Driver
	onPull func(ctx context.Context, ref string) error
}

func (b *blockingPullDriver) PullImage(ctx context.Context, ref string) error {
	return b.onPull(ctx, ref)
}

func TestPrewarmerCancelsInFlightPullOnReplace(t *testing.T) {
	started := make(chan string, 2)
	cancelled := make(chan string, 2)
	drv := &blockingPullDriver{
		Driver: runtimetest.New(),
		onPull: func(ctx context.Context, ref string) error {
			started <- ref
			<-ctx.Done()
			cancelled <- ref
			return ctx.Err()
		},
	}

	pw := &Prewarmer{Paths: xdg.Paths{StateHome: t.TempDir()}, Driver: drv}
	if _, err := pw.Register([]string{"busybox:1.36.1"}, true); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.Run(ctx)
	}()

	select {
	case ref := <-started:
		if ref != "docker.io/library/busybox:1.36.1" {
			t.Fatalf("unexpected pull ref %q", ref)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial prewarm pull")
	}

	// Registering the exact same list again must not cancel an in-flight pull.
	if _, err := pw.Register([]string{"busybox:1.36.1"}, true); err != nil {
		t.Fatal(err)
	}
	select {
	case ref := <-cancelled:
		t.Fatalf("unchanged Register cancelled in-flight pull of %q", ref)
	case <-time.After(50 * time.Millisecond):
	}

	// Replacing with an empty list cancels the in-flight pull of the removed image.
	if _, err := pw.Register(nil, true); err != nil {
		t.Fatal(err)
	}
	select {
	case ref := <-cancelled:
		if ref != "docker.io/library/busybox:1.36.1" {
			t.Fatalf("cancelled ref = %q, want busybox", ref)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replacing prewarm list did not cancel in-flight pull")
	}

	cancel()
	<-done
}
