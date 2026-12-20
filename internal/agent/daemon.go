package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/xdg"
)

// DaemonSocketPath returns $XDG_RUNTIME_DIR/kardus/agent.sock (docs/01 section 8.2),
// falling back to $XDG_STATE_HOME/kardus/agent.sock when XDG_RUNTIME_DIR is unset.
func DaemonSocketPath(paths xdg.Paths) string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(filepath.Clean(runtimeDir), "kardus", "agent.sock")
	}
	return filepath.Join(paths.StateHome, "kardus", "agent.sock")
}

// ServeDaemon listens on the mode-0600 Unix socket sockPath and serves concurrent
// newline-delimited JSON-RPC 2.0 sessions using h. Graceful shutdown closes the socket
// and leaves running box containers untouched (docs/01-architecture.md section 8.2).
func ServeDaemon(ctx context.Context, sockPath string, h *Handler) error {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return fmt.Errorf("create daemon socket dir: %w", err)
	}
	// If a stale socket file exists and nothing answers, remove it cleanly.
	if _, err := os.Stat(sockPath); err == nil {
		if c, derr := net.DialTimeout("unix", sockPath, 500*time.Millisecond); derr == nil {
			_ = c.Close()
			return fmt.Errorf("kardus agent daemon is already listening on %s", sockPath)
		}
		_ = os.Remove(sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("chmod %s: %w", sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	return serveDaemonListener(ctx, ln, h)
}

func serveDaemonListener(ctx context.Context, ln net.Listener, h *Handler) error {
	h.Daemon = true
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			_ = serveRPCStream(ctx, c, c, h)
		}(conn)
	}
}

// serveRPCStream handles newline-delimited JSON-RPC 2.0 requests without writing a banner.
// ServeDaemon uses this loop per accepted Unix socket client.
func serveRPCStream(ctx context.Context, in io.Reader, out io.Writer, h *Handler) error {
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), maxRequestBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		resp := handleLine(ctx, h, line)
		if err := enc.Encode(resp); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ProxyStdioToDaemon connects to a running Layer 2 daemon on sockPath, emits the fixed
// KARDUS-AGENT 1 banner, and copies bytes in both directions (docs/01 section 5.2).
// If no daemon is listening on sockPath, it returns (false, nil) so the caller falls back
// to direct Layer 1 in-process handling.
func ProxyStdioToDaemon(ctx context.Context, sockPath string, in io.Reader, out io.Writer) (bool, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
	if err != nil {
		return false, nil
	}
	defer conn.Close()
	return true, proxyStdioConn(ctx, conn, in, out)
}

func proxyStdioConn(ctx context.Context, conn net.Conn, in io.Reader, out io.Writer) error {
	if _, err := io.WriteString(out, protocol.BannerLine+"\n"); err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	inDone := make(chan struct{})
	go func() {
		defer close(inDone)
		_, _ = io.Copy(conn, in)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, outErr := io.Copy(out, conn)
	_ = conn.Close()
	<-inDone
	if ctx.Err() != nil {
		return nil
	}
	return outErr
}
