package transport

import (
	"context"
	"io"
)

// Stream represents a bidirectional command channel to a remote host.
type Stream interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Stderr() io.Reader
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
type Transport interface {
	OpenStream(ctx context.Context, sshTarget string, remoteArgs []string) (Stream, error)
	RunTTY(ctx context.Context, sshTarget string, remoteArgs []string, opts TTYOptions) (int, error)
	ForwardLocal(ctx context.Context, sshTarget string, opts TunnelOptions) error
}
