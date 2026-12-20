package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// Simple multiplexed stream framing for forwarding the host SSH_AUTH_SOCK into a
// rootless --userns=auto container over a podman exec stdio pipe without host bind mounts.
const (
	relayFrameOpen  byte = 1
	relayFrameData  byte = 2
	relayFrameClose byte = 3
	relayFrameReady byte = 4

	maxRelayFrameBytes = 1 << 20 // 1 MiB per frame
)

type relayConn struct {
	mu sync.Mutex
	w  io.Writer
}

func (rc *relayConn) send(typ byte, id uint32, payload []byte) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var hdr [9]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], id)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))
	if _, err := rc.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := rc.w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readRelayFrame(r io.Reader) (typ byte, id uint32, payload []byte, err error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	typ = hdr[0]
	id = binary.BigEndian.Uint32(hdr[1:5])
	n := binary.BigEndian.Uint32(hdr[5:9])
	if n > maxRelayFrameBytes {
		return 0, 0, nil, fmt.Errorf("relay frame too large (%d bytes)", n)
	}
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return typ, id, payload, nil
}

// RunSSHRelayContainer runs inside the box container ("kardus agent ssh-relay --socket <path>").
// It creates a mode-0600 Unix socket inside /run/kardus tmpfs, sends a ready frame, and
// multiplexes client connections over stdin/stdout back to the host agent. On exit it removes sockPath.
func RunSSHRelayContainer(ctx context.Context, sockPath string, in io.Reader, out io.Writer) error {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return fmt.Errorf("create relay socket dir: %w", err)
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", sockPath, err)
	}
	return runSSHRelayListener(ctx, ln, in, out)
}

func runSSHRelayListener(ctx context.Context, ln net.Listener, in io.Reader, out io.Writer) error {
	tx := &relayConn{w: out}
	if err := tx.send(relayFrameReady, 0, nil); err != nil {
		return err
	}

	var (
		mu     sync.Mutex
		conns  = map[uint32]net.Conn{}
		nextID atomic.Uint32
	)
	closeAll := func() {
		mu.Lock()
		for id, c := range conns {
			_ = c.Close()
			delete(conns, id)
		}
		mu.Unlock()
	}
	defer closeAll()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	// Accept loop: each local SSH agent client gets a unique connID.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				cancel()
				return
			}
			id := nextID.Add(1)
			mu.Lock()
			conns[id] = c
			mu.Unlock()
			if err := tx.send(relayFrameOpen, id, nil); err != nil {
				_ = c.Close()
				cancel()
				return
			}
			go func(id uint32, c net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if werr := tx.send(relayFrameData, id, buf[:n]); werr != nil {
							cancel()
							return
						}
					}
					if rerr != nil {
						_ = tx.send(relayFrameClose, id, nil)
						mu.Lock()
						delete(conns, id)
						mu.Unlock()
						_ = c.Close()
						return
					}
				}
			}(id, c)
		}
	}()

	// Read frames from host and dispatch to active container Unix connections.
	br := bufio.NewReader(in)
	for {
		typ, id, payload, err := readRelayFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		mu.Lock()
		c := conns[id]
		mu.Unlock()
		switch typ {
		case relayFrameData:
			if c != nil {
				if _, werr := c.Write(payload); werr != nil {
					_ = c.Close()
					_ = tx.send(relayFrameClose, id, nil)
				}
			}
		case relayFrameClose:
			if c != nil {
				mu.Lock()
				delete(conns, id)
				mu.Unlock()
				_ = c.Close()
			}
		}
	}
}

// RunSSHRelayHost runs on the host inside "kardus agent exec --forward-agent".
// It waits for the container relay's ready frame, signals readyCh, and dials hostAuthSock
// for every connection opened inside the box.
func RunSSHRelayHost(ctx context.Context, hostAuthSock string, in io.Reader, out io.Writer, readyCh chan<- error) error {
	return runSSHRelayHostDialer(ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", hostAuthSock)
	}, in, out, readyCh)
}

func runSSHRelayHostDialer(ctx context.Context, dialHost func(context.Context) (net.Conn, error), in io.Reader, out io.Writer, readyCh chan<- error) error {
	tx := &relayConn{w: out}
	br := bufio.NewReader(in)

	typ, _, _, err := readRelayFrame(br)
	if err != nil {
		if readyCh != nil {
			readyCh <- err
		}
		return err
	}
	if typ != relayFrameReady {
		err := fmt.Errorf("expected relay ready frame, got %d", typ)
		if readyCh != nil {
			readyCh <- err
		}
		return err
	}
	if readyCh != nil {
		readyCh <- nil
	}

	var (
		mu    sync.Mutex
		conns = map[uint32]net.Conn{}
	)
	defer func() {
		mu.Lock()
		for id, c := range conns {
			_ = c.Close()
			delete(conns, id)
		}
		mu.Unlock()
	}()

	for {
		typ, id, payload, err := readRelayFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		switch typ {
		case relayFrameOpen:
			c, dialErr := dialHost(ctx)
			if dialErr != nil {
				_ = tx.send(relayFrameClose, id, nil)
				continue
			}
			mu.Lock()
			conns[id] = c
			mu.Unlock()
			go func(id uint32, c net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if werr := tx.send(relayFrameData, id, buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						_ = tx.send(relayFrameClose, id, nil)
						mu.Lock()
						delete(conns, id)
						mu.Unlock()
						_ = c.Close()
						return
					}
				}
			}(id, c)

		case relayFrameData:
			mu.Lock()
			c := conns[id]
			mu.Unlock()
			if c != nil {
				if _, werr := c.Write(payload); werr != nil {
					_ = c.Close()
					_ = tx.send(relayFrameClose, id, nil)
				}
			}

		case relayFrameClose:
			mu.Lock()
			c := conns[id]
			delete(conns, id)
			mu.Unlock()
			if c != nil {
				_ = c.Close()
			}
		}
	}
}
