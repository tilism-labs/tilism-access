package readagent

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	bindExtension = "session-bind@openssh.com"
	maxBinds      = 16
	// maxBindBody caps the body of a bind request. A request over it is refused before it is parsed.
	maxBindBody = 64 << 10
)

// Bind is what 1 session-bind request said: the session identifier of the ssh connection to a server, and whether ssh
// made the bind for a forwarded agent connection.
type Bind struct {
	SessionID  []byte
	Forwarding bool
}

// BoundSigner is the 1 key of a holder that signs only for a connection that ssh has bound to a session, and it decides
// what it signs from the data and the binds of the connection that asks. The binds are in the order that ssh sent them.
type BoundSigner interface {
	PublicKey() ssh.PublicKey
	// SignBound signs data, or refuses it with an error that wraps [ErrRefused].
	SignBound(binds []Bind, data []byte) (*ssh.Signature, error)
}

// boundHolder is the [agent.ExtendedAgent] of 1 connection of a login holder: it lists its key, signs through a
// [BoundSigner] with the connection's binds, and refuses every other request. Only [boundHolder.bind] writes
// bindRefused, and never back to false.
type boundHolder struct {
	signer BoundSigner
	binds  []Bind
	// bindRefused is whether a bind of the connection was refused, after which the connection signs nothing.
	bindRefused bool
}

func (b *boundHolder) List() ([]*agent.Key, error) { return keyList(b.signer.PublicKey()), nil }

func (b *boundHolder) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return b.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data only when key is the holder's own key and the signer accepts the connection's binds. Any flag is
// refused, and a connection that has had a bind refused is refused every signature.
func (b *boundHolder) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	switch {
	case b.bindRefused:
		return nil, fmt.Errorf("%w: a bind of this connection was refused", ErrRefused)
	case flags != 0:
		return nil, fmt.Errorf("%w: it signs with no flags", ErrRefused)
	case !bytes.Equal(key.Marshal(), b.signer.PublicKey().Marshal()):
		return nil, fmt.Errorf("%w: that is not its key", ErrRefused)
	}
	return b.signer.SignBound(b.binds, data)
}

// Extension takes a session-bind request and refuses every other extension.
func (b *boundHolder) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != bindExtension {
		return nil, agent.ErrExtensionUnsupported
	}
	return nil, b.bind(contents)
}

// bind records a session-bind request body, which is capped before it is parsed, and a connection keeps at most [maxBinds] of
// them. It never verifies the host key's signature, because a process of this user that reaches the socket can already ask for
// any login. A refused bind marks the connection ([boundHolder.bindRefused]), because it may have been the 1 that said the
// connection is forwarded.
func (b *boundHolder) bind(body []byte) error {
	next, err := b.nextBind(body)
	if err != nil {
		b.bindRefused = true
		return err
	}
	b.binds = append(b.binds, next)
	return nil
}

// nextBind is the [Bind] that body says, or an error that wraps [ErrRefused].
func (b *boundHolder) nextBind(body []byte) (Bind, error) {
	switch {
	case len(b.binds) >= maxBinds:
		return Bind{}, fmt.Errorf("%w: a connection binds at most %d sessions", ErrRefused, maxBinds)
	case len(body) > maxBindBody:
		return Bind{}, fmt.Errorf("%w: a bind is over %d bytes", ErrRefused, maxBindBody)
	}
	var req struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(body, &req); err != nil {
		return Bind{}, fmt.Errorf("%w: a bind that does not parse: %w", ErrRefused, err)
	}
	return Bind{SessionID: slices.Clone(req.SessionID), Forwarding: req.Forwarding}, nil
}

func (*boundHolder) Add(agent.AddedKey) error       { return ErrRefused }
func (*boundHolder) Remove(ssh.PublicKey) error     { return ErrRefused }
func (*boundHolder) RemoveAll() error               { return ErrRefused }
func (*boundHolder) Lock([]byte) error              { return ErrRefused }
func (*boundHolder) Unlock([]byte) error            { return ErrRefused }
func (*boundHolder) Signers() ([]ssh.Signer, error) { return nil, ErrRefused }

// ServeBound is [Serve] for a key that signs only for connections that ssh has bound to a session: each connection has its
// own agent, which keeps the connection's binds and signs through s. It has [Serve]'s limits on who may connect and when
// it stops, and the same results.
func ServeBound(ctx context.Context, l *net.UnixListener, s BoundSigner, sock string) error {
	return serveAgents(ctx, l, func() agent.Agent { return &boundHolder{signer: s} }, sock, os.Geteuid(), watchEvery)
}
