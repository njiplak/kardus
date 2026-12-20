package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
)

// Stream represents a bidirectional command channel to a remote host.
type Stream interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	// StderrTail returns the last bytes the remote command wrote on stderr.
	StderrTail() string
	Wait() error
	Close() error
}

// TTYOptions configures an interactive terminal session over SSH.
type TTYOptions struct {
	ForwardAgent bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// TunnelOptions configures a local 127.0.0.1 TCP port forward over SSH.
type TunnelOptions struct {
	LocalPort  int
	RemoteHost string
	RemotePort int
}

// Transport opens encrypted command streams, interactive TTYs, and tunnels to a Linux host.
// remoteArgs must pass ValidateRemoteArgs: the remote login shell joins them with spaces.
type Transport interface {
	// OpenStream starts a non-TTY remote command. Remote stderr is copied to stderr
	// (when not nil) and kept as a bounded tail for error messages.
	OpenStream(ctx context.Context, sshTarget string, remoteArgs []string, stderr io.Writer) (Stream, error)
	RunTTY(ctx context.Context, sshTarget string, remoteArgs []string, opts TTYOptions) (int, error)
	ForwardLocal(ctx context.Context, sshTarget string, opts TunnelOptions) error
}

// ExitCode extracts a process exit code from a Wait error (0 when err is nil, -1 when unknown).
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		return ec.ExitCode()
	}
	return -1
}

// Result is the collected output of a short remote command.
type Result struct {
	Stdout   []byte
	Stderr   string
	ExitCode int
}

// Output runs a short remote command to completion, feeding stdin when not nil.
// A non-zero remote exit code is reported in Result, not as an error.
func Output(ctx context.Context, tr Transport, target string, remoteArgs []string, stdin io.Reader) (Result, error) {
	st, err := tr.OpenStream(ctx, target, remoteArgs, nil)
	if err != nil {
		return Result{}, err
	}
	defer st.Close()

	copyErr := make(chan error, 1)
	go func() {
		var err error
		if stdin != nil {
			_, err = io.Copy(st.Stdin(), stdin)
		}
		if cerr := st.Stdin().Close(); err == nil {
			err = cerr
		}
		copyErr <- err
	}()

	var out bytes.Buffer
	if _, err := io.Copy(&out, st.Stdout()); err != nil {
		return Result{}, err
	}
	waitErr := st.Wait()
	<-copyErr
	code := ExitCode(waitErr)
	if waitErr != nil && code < 0 {
		return Result{}, waitErr
	}
	return Result{Stdout: out.Bytes(), Stderr: st.StderrTail(), ExitCode: code}, nil
}

// tailBuffer keeps only the last limit bytes written to it.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.limit; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}
