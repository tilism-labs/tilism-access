package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
)

// ErrAgentKeyNotHeld is an agent key that no login holder keeps, when the caller did not allow a start. Nothing was opened or
// started.
var ErrAgentKeyNotHeld = errors.New("keys: the agent's key is not held for ssh, and this command may not start its holder")

type holdInput struct {
	sock      string
	what      string
	start     bool
	notHeld   error
	isHeld    func(held ssh.PublicKey) bool
	keyToHold func(ctx context.Context) ([]byte, ssh.PublicKey, error)
}

// holdKey makes sure that the holder at in.sock holds the key that in.isHeld accepts; without start, anything else is
// in.notHeld and nothing is opened or started. A call whose own context ended returns its error and retires nothing, because
// the caller's budget says nothing of the holder.
func (a Admin) holdKey(ctx context.Context, in holdInput) (held ssh.PublicKey, started bool, err error) {
	held, err = readagent.Holds(ctx, in.sock)
	notRunning := errors.Is(err, readagent.ErrNotRunning)
	switch {
	case err == nil && in.isHeld(held):
		return held, false, nil
	case err == nil || notRunning || errors.Is(err, readagent.ErrNotTheHolder):
	case in.start && ctx.Err() == nil:
	default:
		return nil, false, err
	}
	if !in.start {
		return nil, false, in.notHeld
	}
	if !notRunning {
		if err := readagent.Retire(in.sock); err != nil {
			return nil, false, err
		}
	}
	key, pub, err := in.keyToHold(ctx)
	if err != nil {
		return nil, false, err
	}
	defer clear(key)
	if err := a.startLoginHolder(ctx, in.sock, pub, key); err != nil {
		return nil, false, err
	}
	if held, err = readagent.Holds(ctx, in.sock); err != nil {
		return nil, false, fmt.Errorf("keys: %s's holder started and does not answer: %w", in.what, err)
	}
	return held, true, nil
}

// HoldAgentKey makes sure the login holder at sock holds only expected, the agent's key, so a process that reaches the socket
// can log in as the agent and can't sign. Anything else is [ErrAgentKeyNotHeld] unless start is set, which opens the sealed
// file at path and refuses one that opens to another key. The file is never made here, and the caller holds the agent lock.
func (a Admin) HoldAgentKey(ctx context.Context, sock, path string, store secretstore.Store, expected ssh.PublicKey, start bool) (ssh.PublicKey, error) {
	held, _, err := a.holdKey(ctx, holdInput{
		sock:    sock,
		what:    "the agent's key",
		start:   start,
		notHeld: ErrAgentKeyNotHeld,
		isHeld:  func(held ssh.PublicKey) bool { return bytes.Equal(held.Marshal(), expected.Marshal()) },
		keyToHold: func(ctx context.Context) ([]byte, ssh.PublicKey, error) {
			return agentKeyToHold(ctx, path, store, expected)
		},
	})
	return held, err
}

// agentKeyToHold opens the sealed agent key at path and refuses a file that is not expected, so that a file swapped in later
// never gets a holder; it never makes the file. The caller clears the key.
func agentKeyToHold(ctx context.Context, path string, store secretstore.Store, expected ssh.PublicKey) ([]byte, ssh.PublicKey, error) {
	f, err := openSealedFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the agent key %s can't be opened, and a link there is refused: %w", path, err)
	}
	key, s, err := unsealedKey(ctx, f, path, agentKeyKind(), os.Geteuid(), store)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.PublicKey().Marshal(), expected.Marshal()) {
		clear(key)
		return nil, nil, fmt.Errorf("keys: %s holds %s, not the key that the agent's record names, %s. Nothing was started",
			path, ssh.FingerprintSHA256(s.PublicKey()), ssh.FingerprintSHA256(expected))
	}
	return key, s.PublicKey(), nil
}
