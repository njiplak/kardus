package gitremote

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/spec"
)

func TestParseURL(t *testing.T) {
	got, err := ParseURL("kardus://ai")
	if err != nil || got != "ai" {
		t.Fatalf("ParseURL(kardus://ai) = (%q, %v)", got, err)
	}
	got, err = ParseURL("kardus://dev/")
	if err != nil || got != "dev" {
		t.Fatalf("ParseURL(kardus://dev/) = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "https://github.com/a/b", "kardus://", "kardus://ai/extra", "kardus://BadName", "kardus://a;id"} {
		if _, err := ParseURL(bad); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
			t.Fatalf("ParseURL(%q): err=%v (code=%d), want ExitUsageConfig", bad, err, spec.ExitCode(err))
		}
	}
}

func TestFetchRefspec(t *testing.T) {
	got, err := FetchRefspec("ai/")
	if err != nil || got != "+refs/heads/ai/*:refs/remotes/kardus/ai/*" {
		t.Fatalf("FetchRefspec(ai/) = (%q, %v)", got, err)
	}
	for _, bad := range []string{"/etc/", "../ai/", "ai:main", "ai*"} {
		if _, err := FetchRefspec(bad); err == nil {
			t.Fatalf("FetchRefspec(%q) succeeded, want error", bad)
		}
	}
}

type pipeStream struct {
	inW    *io.PipeWriter
	outR   *io.PipeReader
	done   chan struct{}
	gotIn  string
	closed bool
}

func newPipeStream(reply string) *pipeStream {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ps := &pipeStream{inW: inW, outR: outR, done: make(chan struct{})}
	go func() {
		defer close(ps.done)
		b, _ := io.ReadAll(inR)
		ps.gotIn = string(b)
		_, _ = io.WriteString(outW, reply)
		_ = outW.Close()
	}()
	return ps
}

func (p *pipeStream) Stdin() io.WriteCloser { return p.inW }
func (p *pipeStream) Stdout() io.Reader     { return p.outR }
func (p *pipeStream) Wait() error           { <-p.done; return nil }
func (p *pipeStream) Close() error          { p.closed = true; _ = p.inW.Close(); _ = p.outR.Close(); return nil }

func TestServeConnectProtocol(t *testing.T) {
	ps := newPipeStream("0000")
	var gotBox, gotSvc string
	in := strings.NewReader("capabilities\nconnect git-upload-pack\n0012want deadbeef\n")
	var out, errOut bytes.Buffer

	err := Serve(context.Background(), "kardus://ai", in, &out, &errOut, func(ctx context.Context, box, svc string) (Stream, error) {
		gotBox, gotSvc = box, svc
		return ps, nil
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if gotBox != "ai" || gotSvc != "git-upload-pack" {
		t.Fatalf("connect called with (%q, %q)", gotBox, gotSvc)
	}
	if out.String() != "connect\n\n\n0000" {
		t.Fatalf("stdout = %q, want %q", out.String(), "connect\n\n\n0000")
	}
	if ps.gotIn != "0012want deadbeef\n" {
		t.Fatalf("forwarded stdin = %q", ps.gotIn)
	}

	// Reject disallowed remote service commands.
	badIn := strings.NewReader("connect sh\n")
	if err := Serve(context.Background(), "kardus://ai", badIn, &bytes.Buffer{}, &bytes.Buffer{}, nil); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("disallowed service: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}
}

func TestConfigureLocalRemoteSetsSafeRefspecAndNoSubmodules(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if err := ConfigureLocalRemote(context.Background(), dir, "ai", "ai/"); err != nil {
		t.Fatalf("ConfigureLocalRemote: %v", err)
	}
	// Running twice must update idempotently without duplicating fetch refspecs.
	if err := ConfigureLocalRemote(context.Background(), dir, "ai", "ai/"); err != nil {
		t.Fatalf("ConfigureLocalRemote (2nd): %v", err)
	}

	checkCfg := func(key, want string) {
		t.Helper()
		out, err := exec.Command("git", "-C", dir, "config", "--get-all", key).CombinedOutput()
		if err != nil {
			t.Fatalf("git config %s: %v (%s)", key, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Fatalf("git config %s = %q, want %q", key, got, want)
		}
	}
	checkCfg("remote.kardus.url", "kardus://ai")
	checkCfg("remote.kardus.fetch", "+refs/heads/ai/*:refs/remotes/kardus/ai/*")
	checkCfg("remote.kardus.fetch.recurseSubmodules", "false")

	// Empty repo without commits returns pushed=false, err=nil.
	pushed, err := PushHEAD(context.Background(), dir, "", nil, &bytes.Buffer{})
	if err != nil || pushed {
		t.Fatalf("PushHEAD on empty repo = (%v, %v), want (false, nil)", pushed, err)
	}
	_ = os.RemoveAll(filepath.Join(dir, ".git"))
}
