package keys

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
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
	if s.SealKeyByHelper() {
		return a.openInHelper(ctx, s, verified, head, device, seal)
	}
	key, err := a.openSealKey(ctx, dir, s)
	if err != nil {
		return nil, err
	}
	return agentdoc.OpenInvite(verified, head, device, key, seal)
}

// openInHelper is [Admin.OpenOwnSeal] for a device whose seal key is its signer helper's. [agentdoc.OpenInviteWith] refuses
// before the helper runs and holds the nonce that the helper answers to the invite's commitment, so a wrong one is
// [agentdoc.ErrSeal]. Of the helper's own failures only its `Seal` is [agentdoc.ErrSeal].
func (a Admin) openInHelper(ctx context.Context, s State, verified agentdoc.VerifiedInvite, head policydoc.Doc, device string, seal []byte) ([]byte, error) {
	r, _ := ownReadKey(s, head)
	key, err := names.SealKey(r.SealKey)
	if err != nil {
		return nil, err
	}
	open := func([]byte, []byte) ([]byte, error) {
		g, err := a.checkedSealHelper(ctx, s, head, device)
		if err != nil {
			return nil, err
		}
		return g.OpenSeal(seal, inviteKeyOf(verified))
	}
	return agentdoc.OpenInviteWith(verified, head, device, key, open, seal)
}

func inviteKeyOf(verified agentdoc.VerifiedInvite) string {
	if inv, ok := verified.Invite(); ok {
		return inv.InviteKey
	}
	inv, _ := verified.DeviceInvite()
	return inv.InviteKey
}

// openSealKey is the private half of the seal key that s records, from the sealed file in dir, as a key exchange and no
// signer. The caller has sent a device whose seal key is its signer helper's to [Admin.openInHelper].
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
