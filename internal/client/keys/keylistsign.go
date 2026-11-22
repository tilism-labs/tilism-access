package keys

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// signsKeyList is whether this device can have k sign the first key list: every admin key but another device's, whose signer is
// on that device.
func (k Key) signsKeyList() bool { return k.Kind != kindDevice }

// KeyListSigners are the public keys of the admin keys of s that sign the key list of the first publish from this device, in the
// order of s.Keys. A key that another device holds is left out, because a first publish can't ask that device.
func (s State) KeyListSigners() ([]ssh.PublicKey, error) {
	var out []ssh.PublicKey
	for _, k := range s.Keys {
		if !k.signsKeyList() {
			continue
		}
		pub, err := names.KeyLine(k.Pub)
		if err != nil {
			return nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// SignKeyList has each admin key of s that [State.KeyListSigners] names, other than the keys in except, sign list and returns the armored signatures in the order
// of s.Keys. list must name the key that signs it. Any failure is the error of the whole call and returns no signature.
func (a Admin) SignKeyList(ctx context.Context, s State, list []byte, except ...ssh.PublicKey) ([][]byte, error) {
	kl, err := policydoc.DecodeKeyList(list)
	if err != nil {
		return nil, fmt.Errorf("the key list to sign is not one: %w", err)
	}
	skip := make(map[string]bool, len(except))
	for _, pk := range except {
		skip[sshsig.SecretID(pk)] = true
	}
	var sigs [][]byte
	for _, k := range s.Keys {
		switch {
		case !k.signsKeyList():
			a.say(a.Err, "%s is another device's key, and signs a key list of its own at its next publish.\n", k.Label)
			continue
		case skip[secretID(k.Pub)]:
			continue
		}
		sig, err := a.signKeyList(ctx, k, kl, list)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, sig)
	}
	return sigs, nil
}

func (a Admin) signKeyList(ctx context.Context, k Key, kl policydoc.KeyList, list []byte) ([]byte, error) {
	named := false
	for _, ak := range kl.AdminKeys.All() {
		named = named || secretID(ak.Key) == secretID(k.Pub)
	}
	if !named {
		return nil, fmt.Errorf("the key list does not name %s, so that key does not sign it", k.Label)
	}
	a.say(a.Err, "Touch your key %s to sign the key list that lets it recover your account.\n", k.Label)
	g, pub, err := a.open(ctx, k)
	if err != nil {
		return nil, a.keyListRefusal(k, err)
	}
	if err := g.Register(policydoc.KeyListNamespace, list); err != nil {
		return nil, a.keyListRefusal(k, err)
	}
	armored, err := sshsig.Sign(g, policydoc.KeyListNamespace, list)
	if err != nil {
		return nil, a.keyListRefusal(k, err)
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{pub}, policydoc.KeyListNamespace, list, armored); err != nil {
		return nil, a.keyListRefusal(k, fmt.Errorf("the signature does not verify under the key recorded for %s: %w", k.Label, err))
	}
	return armored, nil
}

func (a Admin) keyListRefusal(k Key, err error) error {
	if k.Kind == kindRecovery && errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s did not sign the key list, and nothing was signed or published: its key file %s is not there. Put the file back for this publish, and move it offline again afterwards: %w", k.Label, k.Signer.Path, err)
	}
	return fmt.Errorf("%s did not sign the key list, and nothing was signed or published. Plug it in or fix what the error says, and run tilism publish again: %w", k.Label, err)
}
