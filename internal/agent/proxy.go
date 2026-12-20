package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
)

// ProxySpec aliases runtime.ProxySpec for agent proxy startup.
type ProxySpec = runtime.ProxySpec

var (
	proxyMetadataPrefixes = mustParsePrefixes(
		"169.254.169.254/32",
		"fd00:ec2::254/128",
		"100.100.100.200/32",
	)
	proxyPrivatePrefixes = mustParsePrefixes(
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"fc00::/7",
		"fe80::/10",
	)
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressProxy enforces an exact host:port allowlist and prevents SSRF / DNS-rebinding
// to loopback, metadata, and private network ranges.
type EgressProxy struct {
	allow         map[string]struct{}
	blockMetadata bool
	blockPrivate  bool
	lookupIP      func(ctx context.Context, host string) ([]netip.Addr, error)
	dial          func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowLoopbackForTests permits dialing loopback only in unit tests.
	AllowLoopbackForTests bool
}

// NewEgressProxy constructs an EgressProxy from s.
func NewEgressProxy(s ProxySpec) (*EgressProxy, error) {
	allow := make(map[string]struct{}, len(s.Allow))
	for _, raw := range s.Allow {
		if err := spec.ValidateNetworkAllowEntry(raw); err != nil {
			return nil, err
		}
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			return nil, err
		}
		allow[canonicalHostPort(host, port)] = struct{}{}
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return &EgressProxy{
		allow:         allow,
		blockMetadata: s.BlockMetadata,
		blockPrivate:  s.BlockPrivate,
		lookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial: d.DialContext,
	}, nil
}

func canonicalHostPort(host, port string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return net.JoinHostPort(h, port)
}

func (p *EgressProxy) isAllowedTarget(host, port string) bool {
	_, ok := p.allow[canonicalHostPort(host, port)]
	return ok
}

func (p *EgressProxy) checkAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("destination IP %s is blocked", addr)
	}
	if addr.IsLoopback() && !p.AllowLoopbackForTests {
		return fmt.Errorf("destination IP %s is loopback", addr)
	}
	if p.blockMetadata {
		for _, pref := range proxyMetadataPrefixes {
			if pref.Contains(addr) {
				return fmt.Errorf("destination IP %s is blocked (metadata)", addr)
			}
		}
	}
	if p.blockPrivate {
		for _, pref := range proxyPrivatePrefixes {
			if pref.Contains(addr) {
				return fmt.Errorf("destination IP %s is blocked (private network)", addr)
			}
		}
	}
	return nil
}

// dialValidated resolves host, verifies every resolved IP against metadata/private/loopback
// rules, and dials the validated IP directly to stop DNS-rebinding attacks.
func (p *EgressProxy) dialValidated(ctx context.Context, host, port string) (net.Conn, error) {
	if !p.isAllowedTarget(host, port) {
		return nil, spec.PolicyError(fmt.Sprintf("egress to %s is not in network.allow", net.JoinHostPort(host, port)), nil)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, spec.UsageError(fmt.Sprintf("invalid port %q", port), err)
	}

	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		addrs, err = p.lookupIP(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no IP addresses", host)
		}
	}
	for _, a := range addrs {
		if err := p.checkAddr(a); err != nil {
			return nil, spec.PolicyError(err.Error(), nil)
		}
	}

	var lastErr error
	for _, a := range addrs {
		conn, err := p.dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), uint16(portNum)).String())
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// upstreamSetupTimeout bounds the DNS lookup and dial of one proxied request.
const upstreamSetupTimeout = 30 * time.Second

// upstreamContext detaches upstream setup from client cancellation. A client may
// half-close its side after it sends the request (busybox wget does), and net/http then
// cancels r.Context() although the client still waits for the response.
func upstreamContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), upstreamSetupTimeout)
}

func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "CONNECT requires host:port", http.StatusBadRequest)
		return
	}
	ctx, cancel := upstreamContext(r)
	upstream, err := p.dialValidated(ctx, host, port)
	cancel()
	if err != nil {
		status := http.StatusBadGateway
		if spec.ExitCode(err) == spec.ExitPolicyTrust {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	c2uDone := make(chan struct{})
	go func() {
		defer close(c2uDone)
		if buf.Reader.Buffered() > 0 {
			_, _ = io.Copy(upstream, buf)
		} else {
			_, _ = io.Copy(upstream, client)
		}
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-c2uDone
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "proxy request requires absolute http or https URL", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := r.URL.Port()
	if port == "" {
		if r.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if !p.isAllowedTarget(host, port) {
		http.Error(w, fmt.Sprintf("egress to %s is not in network.allow", net.JoinHostPort(host, port)), http.StatusForbidden)
		return
	}

	// The request context also governs the response body, so it gets no overall timeout:
	// the dialer and ResponseHeaderTimeout bound the setup (see upstreamContext).
	outReq := r.Clone(context.WithoutCancel(r.Context()))
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, pt, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return p.dialValidated(ctx, h, pt)
		},
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if spec.ExitCode(err) == spec.ExitPolicyTrust {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	stripHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "Te", "Trailers", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

// RunProxy starts the HTTP/HTTPS CONNECT allowlist proxy on listenAddr until ctx ends.
func RunProxy(ctx context.Context, listenAddr string, s ProxySpec) error {
	handler, err := NewEgressProxy(s)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
