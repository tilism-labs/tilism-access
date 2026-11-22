// Package readagent holds an unlocked signing key for a login session in an ssh-agent process that only lists its 1 key and
// signs with it, and only for its own user. The caller passes a signer that limits itself, because this package decides
// nothing about what it signs.
package readagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/unixpeer"
)

const (
	watchEvery   = 2 * time.Second
	connDeadline = 10 * time.Second
)

var ErrRefused = errors.New("readagent: the holder lists its key and signs with it, and does nothing else")

// holder is the [agent.Agent] of the process, written out and not built on the library's keyring, whose methods add and
// remove keys. It has none of the library's extended methods, so [agent.ServeAgent] routes a signature request to Sign
// alone and fails an extension request.
type holder struct{ signer ssh.Signer }

func (h holder) List() ([]*agent.Key, error) { return keyList(h.signer.PublicKey()), nil }

func keyList(pub ssh.PublicKey) []*agent.Key {
	return []*agent.Key{{Format: pub.Type(), Blob: pub.Marshal()}}
}

// Sign signs data when key is the holder's own key, and refuses any other key.
func (h holder) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if !bytes.Equal(key.Marshal(), h.signer.PublicKey().Marshal()) {
		return nil, fmt.Errorf("%w: that is not its key", ErrRefused)
	}
	return h.signer.Sign(rand.Reader, data)
}

func (holder) Add(agent.AddedKey) error       { return ErrRefused }
func (holder) Remove(ssh.PublicKey) error     { return ErrRefused }
func (holder) RemoveAll() error               { return ErrRefused }
func (holder) Lock([]byte) error              { return ErrRefused }
func (holder) Unlock([]byte) error            { return ErrRefused }
func (holder) Signers() ([]ssh.Signer, error) { return nil, ErrRefused }

// Serve answers the ssh-agent protocol on l, the listener at sock, with the 1 key of s, until ctx ends or sock is no longer
// the socket that l was bound at, and then returns nil. Serve closes l on return and never unlinks sock, which by then may
// be another process's.
func Serve(ctx context.Context, l *net.UnixListener, s ssh.Signer, sock string) error {
	return serve(ctx, l, s, sock, os.Geteuid(), watchEvery)
}

// serve is [Serve] for the user uid, the only user whose processes get an answer, with the socket looked at every poll.
func serve(ctx context.Context, l *net.UnixListener, s ssh.Signer, sock string, uid int, poll time.Duration) error {
	h := holder{s}
	return serveAgents(ctx, l, func() agent.Agent { return h }, sock, uid, poll)
}

// serveAgents is the accept loop of [serve] and [ServeBound]: every connection from a process of uid is answered by the agent
// that newAgent makes for it, so state is kept per connection.
func serveAgents(ctx context.Context, l *net.UnixListener, newAgent func() agent.Agent, sock string, uid int, poll time.Duration) error {
	l.SetUnlinkOnClose(false)
	defer func() { _ = l.Close() }()
	bound, err := os.Lstat(sock) //nolint:gosec // G703: the socket path that the holder's starter named, which is the listener's own
	switch {
	case err != nil:
		return fmt.Errorf("readagent: the holder's socket: %w", err)
	case bound.Mode().Type() != fs.ModeSocket:
		return fmt.Errorf("readagent: %s is not a socket", canon.Quote([]byte(sock)))
	}
	var conns sync.WaitGroup
	defer conns.Wait()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	context.AfterFunc(ctx, func() { _ = l.Close() })
	go watch(ctx, stop, sock, bound, poll)
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("readagent: accept: %w", err)
		}
		conns.Go(func() { serveConn(ctx, newAgent(), conn, uid) })
	}
}

// watch calls stop when sock is no longer the socket that bound described. The kind of file is compared as well, because a
// file that takes the name of a removed socket may get its inode number.
func watch(ctx context.Context, stop func(), sock string, bound os.FileInfo, poll time.Duration) {
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if fi, err := os.Lstat(sock); err != nil || fi.Mode().Type() != fs.ModeSocket || !os.SameFile(bound, fi) { //nolint:gosec // G703: the socket path of Serve
				stop()
				return
			}
		}
	}
}

// serveConn answers 1 connection only after the kernel's record of its peer says that it is a process of uid. A refused
// peer is closed without a byte read or written, so that it learns nothing, not even that this is a holder.
func serveConn(ctx context.Context, a agent.Agent, conn *net.UnixConn, uid int) {
	defer func() { _ = conn.Close() }()
	if unixpeer.Check(conn, uid) != nil {
		return
	}
	if conn.SetDeadline(time.Now().Add(connDeadline)) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Every connection ends in an EOF or the deadline, which are not failures of the holder.
	_ = agent.ServeAgent(a, conn)
}
