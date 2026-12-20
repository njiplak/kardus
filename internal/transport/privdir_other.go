//go:build !unix

package transport

// privateDir reports false off Unix, where OpenSSH has no ControlMaster sockets.
func privateDir(dir string) bool { return false }
