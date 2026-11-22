//go:build unix

package syncd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

const maxKeyFile = 4 << 10

// ErrKey means that sync/key is not an unencrypted OpenSSH ed25519 private key, so sync cannot start. It is never
// replaced by a new key, because apply's report binds the key that is there.
var ErrKey = errors.New("syncd: sync/key is not an unencrypted OpenSSH ed25519 private key")

// loadKey returns sync's own key, made at its first start and then read from sync/ under the spool's rules for its own
// files. A sync/key.pub that was lost or damaged is made again from the key and never from a new one.
func loadKey(side *spool.SyncSide) (ed25519.PrivateKey, error) {
	b, err := side.ReadOwn(spool.SyncKeyName, maxKeyFile)
	var key ed25519.PrivateKey
	switch {
	case errors.Is(err, os.ErrNotExist):
		key, err = newKey(side)
	case err == nil:
		key, err = parseKey(b)
	}
	if err != nil {
		return nil, err
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return nil, fmt.Errorf("syncd: %w", err)
	}
	line := ssh.MarshalAuthorizedKey(pub)
	if have, err := side.ReadOwn(spool.FetcherKeyName, len(line)); err == nil && bytes.Equal(have, line) {
		return key, nil
	}
	return key, side.WriteOwn(spool.FetcherKeyName, line, 0o644)
}

// newKey makes an ed25519 key and writes it to sync/key at 0600, whole or not at all.
func newKey(side *spool.SyncSide) (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("syncd: new key: %w", err)
	}
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, fmt.Errorf("syncd: new key: %w", err)
	}
	return key, side.WriteOwn(spool.SyncKeyName, pem.EncodeToMemory(blk), 0o600)
}

func parseKey(b []byte) (ed25519.PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKey, err)
	}
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		return *k, nil
	case ed25519.PrivateKey:
		return k, nil
	}
	return nil, fmt.Errorf("%w: it is a %T", ErrKey, raw)
}
