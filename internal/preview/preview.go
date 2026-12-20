// Package preview routes traffic from outside to a localhost port on a remote host
// (docs/01-architecture.md section 6.1).
package preview

import (
	"context"
	"fmt"

	"ilzam.dev/kardus/internal/transport"
)

// Endpoint describes an active preview route to a box port.
type Endpoint struct {
	URL        string `json:"url"`
	LocalPort  int    `json:"local_port"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
	BoxPort    int    `json:"box_port"`
	Public     bool   `json:"public"`
}

// Provider routes workstation or public HTTPS traffic to a box port on a host.
type Provider interface {
	Expose(ctx context.Context, sshTarget string, ep Endpoint) error
}

// SSHTunnel is the Layer 1 PreviewProvider: an encrypted local 127.0.0.1 SSH port forward.
type SSHTunnel struct {
	Transport transport.Transport
}

// Expose forwards 127.0.0.1:<LocalPort> to <RemoteHost>:<RemotePort> over SSH until ctx is cancelled.
func (s SSHTunnel) Expose(ctx context.Context, sshTarget string, ep Endpoint) error {
	if ep.Public {
		return fmt.Errorf("public previews require Layer 3")
	}
	return s.Transport.ForwardLocal(ctx, sshTarget, transport.TunnelOptions{
		LocalPort:  ep.LocalPort,
		RemoteHost: ep.RemoteHost,
		RemotePort: ep.RemotePort,
	})
}
