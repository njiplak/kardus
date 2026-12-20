package preview

import (
	"context"

	"ilzam.dev/kardus/internal/config"
)

// Endpoint describes an exposed preview route to a box port.
type Endpoint struct {
	URL        string
	LocalPort  int
	RemotePort int
	Public     bool
}

// Provider routes workstation or public HTTPS traffic to a host-localhost box port.
type Provider interface {
	Expose(ctx context.Context, box *config.ResolvedBox, hostPort, localPort int, public bool) (Endpoint, error)
}
