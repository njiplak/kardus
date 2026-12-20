package hostclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
)

// Client sends typed JSON-RPC 2.0 requests to the remote host agent over Transport.
type Client interface {
	Call(ctx context.Context, method string, params any, result any) error
	CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error)
	Close() error
}

// AgentDir is the host agent install root relative to the remote home directory
// (docs/01-architecture.md section 5.1).
const AgentDir = ".local/share/kardus/agent"

var versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// ValidateAgentVersion rejects version strings that cannot appear in a remote path.
func ValidateAgentVersion(ver string) error {
	if !versionPattern.MatchString(ver) {
		return spec.UsageError(fmt.Sprintf("invalid host agent version %q", ver), nil)
	}
	return nil
}

// AgentArgs returns the remote command words that launch the versioned host agent:
// ~/.local/share/kardus/agent/<ver>/kardus <sub...>.
func AgentArgs(ver string, sub ...string) ([]string, error) {
	if err := ValidateAgentVersion(ver); err != nil {
		return nil, err
	}
	return append([]string{"~/" + AgentDir + "/" + ver + "/kardus"}, sub...), nil
}

// AgentMissingError reports that the versioned host agent binary is not installed
// (the remote shell exited 127 before printing the banner).
type AgentMissingError struct {
	Target  string
	Version string
}

func (e *AgentMissingError) Error() string {
	return fmt.Sprintf("host agent %s is not installed on %s", e.Version, e.Target)
}

// RPC is the newline-delimited JSON-RPC 2.0 client over one "agent stdio" stream.
type RPC struct {
	target string
	stream transport.Stream
	r      *bufio.Reader
	mu     sync.Mutex
	nextID int64
	stop   func() bool

	// Hello holds the negotiated agent.hello result.
	Hello protocol.HelloResult
}

// Dial starts "<agent> agent stdio" on target, discards output before the banner,
// and negotiates the protocol with agent.hello (docs/04-cli-and-host-protocol.md section 3).
func Dial(ctx context.Context, tr transport.Transport, target, agentVersion string) (*RPC, error) {
	args, err := AgentArgs(agentVersion, "agent", "stdio")
	if err != nil {
		return nil, err
	}
	st, err := tr.OpenStream(ctx, target, args, nil)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(st.Stdout())
	if _, err := protocol.ReadBanner(r); err != nil {
		_ = st.Stdin().Close()
		waitErr := st.Wait()
		_ = st.Close()
		return nil, startError(target, agentVersion, st.StderrTail(), waitErr, err)
	}

	c := &RPC{target: target, stream: st, r: r}
	c.stop = context.AfterFunc(ctx, func() { _ = st.Close() })

	want := protocol.ProtocolRange{Min: version.ProtocolMin, Max: version.ProtocolMax}
	if err := c.Call(ctx, protocol.MethodAgentHello, protocol.HelloParams{CLIVersion: version.Version, Protocol: want}, &c.Hello); err != nil {
		_ = c.Close()
		return nil, err
	}
	if c.Hello.Protocol < want.Min || c.Hello.Protocol > want.Max {
		_ = c.Close()
		return nil, spec.PrerequisiteError(fmt.Sprintf("host agent on %s negotiated unsupported protocol %d (CLI supports %d-%d)", target, c.Hello.Protocol, want.Min, want.Max), nil)
	}
	return c, nil
}

func startError(target, ver, stderr string, waitErr, bannerErr error) error {
	code := transport.ExitCode(waitErr)
	detail := strings.TrimSpace(stderr)
	switch {
	case code == 127:
		return &AgentMissingError{Target: target, Version: ver}
	case code == 255:
		return spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, detail), nil).
			WithReason(spec.ReasonHostUnreachable, "check SSH access to the host, then run: kardus host check")
	case detail != "":
		return spec.TransportError(fmt.Sprintf("host agent on %s did not start (exit %d): %s", target, code, detail), bannerErr)
	default:
		return spec.TransportError(fmt.Sprintf("host agent on %s did not start (exit %d)", target, code), bannerErr)
	}
}

// Target returns the ssh target this client is connected to.
func (c *RPC) Target() string { return c.target }

// Call sends one request and decodes the result into result (when not nil).
func (c *RPC) Call(ctx context.Context, method string, params any, result any) error {
	raw, err := c.CallRaw(ctx, method, params)
	if err != nil {
		return err
	}
	if result == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return &spec.Error{Code: spec.ExitGeneral, Category: "protocol", Message: fmt.Sprintf("decode %s result", method), Err: err}
	}
	return nil
}

// CallRaw sends one request and returns the raw JSON result.
func (c *RPC) CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if params == nil {
		params = struct{}{}
	}
	p, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	id := c.nextID
	c.nextID++
	line, err := json.Marshal(protocol.Request{JSONRPC: "2.0", ID: id, Method: method, Params: p})
	if err != nil {
		return nil, err
	}
	if _, err := c.stream.Stdin().Write(append(line, '\n')); err != nil {
		return nil, c.lost(ctx, err)
	}

	for {
		respLine, err := c.r.ReadBytes('\n')
		if err != nil {
			return nil, c.lost(ctx, err)
		}
		var resp protocol.Response
		if err := json.Unmarshal(respLine, &resp); err != nil {
			return nil, &spec.Error{Code: spec.ExitGeneral, Category: "protocol", Message: "invalid JSON-RPC response from host agent", Err: err}
		}
		if resp.ID != id {
			continue
		}
		if resp.Error != nil {
			return nil, resp.Error.ToSpecError()
		}
		return resp.Result, nil
	}
}

func (c *RPC) lost(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	detail := strings.TrimSpace(c.stream.StderrTail())
	if detail != "" {
		return spec.TransportError(fmt.Sprintf("connection to host agent on %s lost: %s", c.target, detail), err)
	}
	return spec.TransportError(fmt.Sprintf("connection to host agent on %s lost", c.target), err)
}

// Close ends the agent stdio session. The agent exits when its stdin closes.
func (c *RPC) Close() error {
	if c.stop != nil {
		c.stop()
	}
	_ = c.stream.Stdin().Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, c.r)
		_ = c.stream.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return c.stream.Close()
}

// IsAgentMissing reports whether err means the host agent binary must be pushed first.
func IsAgentMissing(err error) bool {
	var m *AgentMissingError
	return errors.As(err, &m)
}
