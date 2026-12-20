package hostclient

import (
	"context"
	"encoding/json"
)

// Client sends typed JSON-RPC 2.0 requests to the remote host agent over Transport.
type Client interface {
	Call(ctx context.Context, method string, params any, result any) error
	CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error)
	Close() error
}
