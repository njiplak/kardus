//go:build linux

package agent

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// WatchHangup calls cancel when the reader of f goes away. Over "ssh -T" sshd sends no
// signal when the client disconnects; it only closes the pipe or socket behind the agent
// stdout, which poll reports as POLLHUP or POLLERR even with no requested events.
func WatchHangup(ctx context.Context, f *os.File, cancel context.CancelFunc) {
	fds := []unix.PollFd{{Fd: int32(f.Fd())}}
	for ctx.Err() == nil {
		n, err := unix.Poll(fds, 1000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		if n > 0 && fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			cancel()
			return
		}
	}
}
