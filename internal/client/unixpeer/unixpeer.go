// Package unixpeer reads who is at the other end of a unix socket. [Check] asks the kernel for a peer's uid.
package unixpeer

import (
	"errors"
	"fmt"
	"net"
)

var ErrWrongPeer = errors.New("the other end of the socket belongs to another user")

// Check returns nil when the process at the other end of c runs as uid, and an error otherwise. A uid below 0 matches
// no peer, and a system without peer credentials is an error, so that a check that cannot be made is never a pass.
func Check(c *net.UnixConn, uid int) error {
	peer, err := peerUID(c)
	if err != nil {
		return fmt.Errorf("unixpeer: reading the peer's credentials: %w", err)
	}
	if int64(peer) != int64(uid) {
		return fmt.Errorf("unixpeer: the peer is uid %d, not %d: %w", peer, uid, ErrWrongPeer)
	}
	return nil
}
