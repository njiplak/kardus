//go:build unix

package agent

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func diskStats(path string) (totalBytes, freeBytes int64) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	return int64(st.Blocks * bsize), int64(st.Bavail * bsize)
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
