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
	if err := s.OpensOwnSeal(device); err != nil {
		return nil, err
	}
	key, err := a.openSealKey(ctx, dir, s)
	if err != nil {
		return nil, err
	}
	return agentdoc.OpenInvite(verified, head, device, key, seal)
}

// ErrSealOpensInHelper is a device whose seal key is its signer helper's, which never gives the private half out, so there is
// no file here to open a seal with. Such a device makes and approves no agent invite.
var ErrSealOpensInHelper = errors.New("this device's seal key is its signer helper's, which opens its own entry of a seal with open-seal, and this tilism does not ask it to yet (access#894), so it makes and approves no agent invite")

// OpensOwnSeal is nil when this CLI can open the seal entry of device, and [ErrSealOpensInHelper] naming device when its
// signer helper holds the seal key. The device that makes an invite runs it before it signs, so that an invite that it could
// not approve costs no touch.
func (s State) OpensOwnSeal(device string) error {
	if s.SealKeyByHelper() {
		return fmt.Errorf("%q: %w", device, ErrSealOpensInHelper)
	}
	return nil
}

// openSealKey is the private half of the seal key that s records, from the sealed file in dir, as a key exchange and no
// signer. The caller has refused a device whose seal key is its signer helper's ([State.OpensOwnSeal]).
func (a Admin) openSealKey(ctx context.Context, dir string, s State) (*ecdh.PrivateKey, error) {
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
