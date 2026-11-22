//go:build !linux && !freebsd && !darwin

package unixpeer

import (
	"errors"
	"net"
)

// peerUID has nothing to read on a system without peer credentials, and [Check] refuses on that error.
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("this system has no peer credentials to read")
}
