//go:build unix

package transport

import (
	"os"
	"syscall"
)

// privateDir reports whether dir is a real directory (not a symlink) with mode 0700 that
// the current user owns.
func privateDir(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
