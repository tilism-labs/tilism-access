package lockout

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// Peer is the 2 ends of an ssh session that sshd is asked about. The zero Peer is a login from loopback.
type Peer struct {
	Client, Server netip.Addr
	Port           uint16
}

// ErrSession is an SSH_CONNECTION that is absent or is not exactly 4 fields, separated by 1 space, of client address,
// client port, server address and server port, with addresses that have no zone and ports from 1 to 65535.
var ErrSession = errors.New("lockout: the owner's ssh session is not known")

// ParseSSHConnection is the Peer of s, the SSH_CONNECTION that sshd gave the owner's session ([ErrSession]). A zone is
// refused because the address goes into a `sshd -T -C` spec, whose fields a zone could add to.
func ParseSSHConnection(s string) (Peer, error) {
	if s == "" {
		return Peer{}, fmt.Errorf("%w: no SSH_CONNECTION was given", ErrSession)
	}
	f := strings.Split(s, " ")
	if len(f) != 4 {
		return Peer{}, fmt.Errorf("%w: SSH_CONNECTION is not 4 fields", ErrSession)
	}
	client, cErr := netip.ParseAddr(f[0])
	server, sErr := netip.ParseAddr(f[2])
	_, clientPort := runner.Port(f[1])
	p, serverPort := runner.Port(f[3])
	if cErr != nil || sErr != nil || !clientPort || !serverPort || client.Zone() != "" || server.Zone() != "" {
		return Peer{}, fmt.Errorf("%w: SSH_CONNECTION is not 2 addresses and 2 ports", ErrSession)
	}
	return Peer{Client: client.Unmap(), Server: server.Unmap(), Port: p}, nil
}

// spec is the connection part of a `sshd -T -C` spec for a login from p. Without a reverse lookup (UseDNS no, sshd's
// default) sshd's host name of a client is its address.
func (p Peer) spec() string {
	if !p.Client.IsValid() {
		return "host=localhost,addr=127.0.0.1"
	}
	return fmt.Sprintf("host=%s,addr=%s,laddr=%s,lport=%d", p.Client, p.Client, p.Server, p.Port)
}
