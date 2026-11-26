package keys

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// OpenOwnSeal opens this device's entry of seal and returns the device's reveal nonce, which the caller holds in memory for
// the command only and never writes. Only [agentdoc.ErrSeal] among its refusals says that the caller cancels the invite. A
// seal key file that is not the seal key that s records is refused, so that a file swapped in later never opens an invite.
func (a Admin) OpenOwnSeal(ctx context.Context, dir string, s State, verified agentdoc.VerifiedInvite, head policydoc.Doc, seal []byte) ([]byte, error) {
	device, err := s.InviteDevice(head)
	if err != nil {
		return nil, err
	}
	key, err := a.openSealKey(ctx, dir, s)
	if err != nil {
		return nil, err
	}
	return agentdoc.OpenInvite(verified, head, device, key, seal)
}

// errSealOpensInHelper is a device whose seal key is its signer helper's, which opens its own entry with `open-seal` and never
// gives the private half out, so no file here opens it.
var errSealOpensInHelper = errors.New("keys: this device's seal key is its signer helper's, which opens its own entry of a seal with open-seal, and this tilism does not ask it to yet (access#894), so nothing was opened")

// openSealKey is the private half of the seal key that s records, from the sealed file in dir, as a key exchange and no
// signer. A device whose seal key is its signer helper's is refused before any file is opened.
func (a Admin) openSealKey(ctx context.Context, dir string, s State) (*ecdh.PrivateKey, error) {
	if s.SealKeyByHelper() {
		return nil, errSealOpensInHelper
	}
	if s.SealKey == "" {
		return nil, s.errNoSealKey(s.headThreshold())
	}
	_, store, err := a.readKeyTarget(ctx, dir, s)
	if err != nil {
		return nil, err
	}
	defer forgetKept(store)
	path := filepath.Join(dir, SealedSealKeyFile)
	raw, opened, err := sealedKey(ctx, path, sealKeyKind(nil), os.Geteuid(), store, false)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if got, _ := pointOf(opened.PublicKey()); got != s.SealKey {
		return nil, fmt.Errorf("keys: %s is not the seal key that state.json records, so nothing was opened", path)
	}
	priv, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("keys: the seal key %s: %w", path, err)
	}
	ec, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("keys: the seal key %s is not an ECDSA key", path)
	}
	return ec.ECDH()
}
