package agent

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestEgressProxyAllowsAllowlistedAndBlocksEverythingElse(t *testing.T) {
	p, err := NewEgressProxy(ProxySpec{
		Allow:         []string{"allowed.example:443", "allowed.example:80"},
		BlockMetadata: true,
		BlockPrivate:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		case "rebind.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "lan.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		case "tailscale.example":
			return []netip.Addr{netip.MustParseAddr("100.64.0.10")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
	}
	var dialed []string
	p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_ = req.Body.Close()
			_, _ = io.WriteString(c2, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nok-from-upstream")
		}()
		return c1, nil
	}

	// 1. Plain HTTP to allowlisted host:port succeeds and dials the validated IP directly.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://allowed.example/hello", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok-from-upstream" {
		t.Fatalf("allowlisted HTTP = (%d, %q)", rec.Code, rec.Body.String())
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:80" {
		t.Fatalf("dialed = %v, want [93.184.216.34:80]", dialed)
	}

	// 2. Plain HTTP to non-allowlisted host is rejected with 403 without dialing.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://evil.example/secret", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed HTTP status = %d, want 403", rec.Code)
	}
	if len(dialed) != 1 {
		t.Fatalf("disallowed host triggered dial: %v", dialed)
	}

	// 3. CONNECT tunnel to allowlisted host:443 succeeds over net.Pipe.
	srvConn, cliConn := net.Pipe()
	defer cliConn.Close()
	srv := &http.Server{Handler: p}
	ln := newPipeListener(srvConn)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	_, _ = io.WriteString(cliConn, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	br := bufio.NewReader(cliConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT allowlisted = (%q, %v)", statusLine, err)
	}
	for {
		line, _ := br.ReadString('\n')
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_, _ = io.WriteString(cliConn, "GET / HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n")
	tunResp, _ := io.ReadAll(br)
	if !strings.Contains(string(tunResp), "ok-from-upstream") {
		t.Fatalf("CONNECT tunnel body = %q", tunResp)
	}

	// 4. DNS rebinding to metadata, RFC 1918, or Tailscale CGNAT is blocked with 403 even if allowlisted.
	p2, _ := NewEgressProxy(ProxySpec{
		Allow:         []string{"rebind.example:80", "lan.example:80", "tailscale.example:80"},
		BlockMetadata: true,
		BlockPrivate:  true,
	})
	p2.lookupIP = p.lookupIP
	p2.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.Fatalf("blocked IP should never be dialed: %s", addr)
		return nil, nil
	}
	for _, target := range []string{"rebind.example:80", "lan.example:80", "tailscale.example:80"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "http://"+target, nil)
		req.Host = target
		p2.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("DNS rebind %s status = %d, want 403 (%s)", target, rec.Code, rec.Body.String())
		}
	}
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newPipeListener(c net.Conn) *pipeListener {
	ch := make(chan net.Conn, 1)
	ch <- c
	return &pipeListener{ch: ch, closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3128} }

func TestSSHRelayRoundTripAndCleanup(t *testing.T) {
	// Exercise full container<->host relay multiplexing over in-memory net.Pipe connections.
	boxLn := &pipeListener{ch: make(chan net.Conn, 4), closed: make(chan struct{})}

	dialMockHostAgent := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 128)
			n, err := c2.Read(buf)
			if err == nil {
				_, _ = c2.Write([]byte("sig:" + string(buf[:n])))
			}
		}()
		return c1, nil
	}

	h2cR, h2cW := io.Pipe()
	c2hR, c2hW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	boxDone := make(chan error, 1)
	go func() {
		boxDone <- runSSHRelayListener(ctx, boxLn, h2cR, c2hW)
	}()

	readyCh := make(chan error, 1)
	hostDone := make(chan error, 1)
	go func() {
		hostDone <- runSSHRelayHostDialer(ctx, dialMockHostAgent, c2hR, h2cW, readyCh)
	}()

	select {
	case err := <-readyCh:
		if err != nil {
			t.Fatalf("relay ready error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relay ready")
	}

	for _, msg := range []string{"req-1", "req-2"} {
		cli, srv := net.Pipe()
		boxLn.ch <- srv
		if _, err := io.WriteString(cli, msg); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(cli)
		_ = cli.Close()
		if err != nil || string(reply) != "sig:"+msg {
			t.Fatalf("reply = (%q, %v), want %q", reply, err, "sig:"+msg)
		}
	}

	cancel()
	_ = h2cW.Close()
	_ = c2hW.Close()
	<-boxDone
	<-hostDone
}

// busybox wget half-closes its side after it sends the request. net/http then cancels
// the request context, which must not abort the upstream lookup and dial.
func TestEgressProxyServesClientThatHalfCloses(t *testing.T) {
	p, err := NewEgressProxy(ProxySpec{Allow: []string{"allowed.example:80", "allowed.example:443"}, BlockMetadata: true, BlockPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	p.lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
	}
	p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			if req, err := http.ReadRequest(bufio.NewReader(c2)); err == nil {
				_ = req.Body.Close()
			}
			_, _ = io.WriteString(c2, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nok-from-upstream")
		}()
		return c1, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	for _, request := range []string{
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
	} {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, request)
		_ = conn.(*net.TCPConn).CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		status, err := bufio.NewReader(conn).ReadString('\n')
		_ = conn.Close()
		if err != nil || !strings.Contains(status, " 200 ") {
			t.Fatalf("%q after half-close: status=%q err=%v", strings.Fields(request)[0], status, err)
		}
	}
}
