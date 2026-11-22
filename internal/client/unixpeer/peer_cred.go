//go:build linux || freebsd || darwin

package unixpeer

import (
	"fmt"
	"net"
)

// peerCred runs read on the socket's file descriptor, which stays valid for the duration of the call, and returns the
// uid it reads. Every system that has peer credentials shares it.
func peerCred(c *net.UnixConn, read func(fd int) (uint32, error)) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("the socket has no file descriptor: %w", err)
	}
	var uid uint32
	var readErr error
	if err := raw.Control(func(fd uintptr) { uid, readErr = read(int(fd)) }); err != nil {
		return 0, fmt.Errorf("the socket is closed: %w", err)
	}
	return uid, readErr
}
