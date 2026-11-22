//go:build linux || freebsd

package runner

import (
	"os"

	"golang.org/x/sys/unix"
)

// isUnixStream reports whether f is an AF_UNIX stream socket, which is what a connection handed to sshd -i is.
func isUnixStream(f *os.File) bool {
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	if err := rc.Control(func(fd uintptr) {
		domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil {
			return
		}
		typ, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		ok = err == nil && domain == unix.AF_UNIX && typ == unix.SOCK_STREAM
	}); err != nil {
		return false
	}
	return ok
}
