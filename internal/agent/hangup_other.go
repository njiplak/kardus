//go:build !linux

package agent

import (
	"context"
	"os"
)

// WatchHangup is a no-op off Linux, where the host agent never runs.
func WatchHangup(ctx context.Context, f *os.File, cancel context.CancelFunc) {}
