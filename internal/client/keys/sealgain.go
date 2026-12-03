package keys

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// EnsureSealKey makes a seal key for a device that has a read key and none, records it in s, saves s and reports whether it
// made one; a device whose seal key is its signer's ([State.SealKeyBySigner]) records the signer's answer instead
// ([Admin.recordHelperSealKey]). A read key under a passphrase is opened first and the seal key sealed under the same
// passphrase, because a running holder never gives it. The caller holds the owner lock.
func (a Admin) EnsureSealKey(ctx context.Context, dir string, s *State, head *policydoc.Doc) (bool, error) {
	if s.ReadKey == "" {
		return false, nil
	}
	if s.SealKeyBySigner() {
		return a.recordHelperSealKey(ctx, dir, s, head)
	}
	if s.SealKey != "" || !s.makesSealKey() {
		return false, nil
	}
	recorded, store, err := a.readKeyTarget(ctx, dir, *s)
	if err != nil {
		return false, err
	}
	defer keepPassphrase(store)()
	if usesHolder(store) {
		a.say(a.Err, "This device has no seal key yet, so Tilism Access makes one and seals it under your read key's passphrase, which it asks for once.\n")
		opened, err := readKeySigner(ctx, dir, os.Geteuid(), store, false)
		if err != nil {
			return false, err
		}
		if !sameKey(keyLine(opened.PublicKey()), recorded) {
			return false, fmt.Errorf("keys: the read key file in %s is not the read key that state.json records, so no seal key was sealed under its passphrase", dir)
		}
	}
	sealKey, err := a.ensureSealKey(ctx, dir, os.Geteuid(), store, sealKeyTaken(*s, head))
	if err != nil {
		return false, err
	}
	s.SealKey = sealKey
	return true, Save(dir, *s)
}

var errHelperDoesNotSign = errors.New("keys: this device's seal key is its signer's, and the key that signs here is not the signer's admin key, as when that key is staged or marked for removal, so the signer can't be asked for it")

// recordHelperSealKey records in s, and saves, the seal key that the signer helper answers now, and reports whether s records
// one. It asks on every call, because state.json holds only the helper's last answer, and a refused answer or any helper
// failure is an error, so that the caller signs nothing.
func (a Admin) recordHelperSealKey(ctx context.Context, dir string, s *State, head *policydoc.Doc) (bool, error) {
	sealKey, err := a.helperSealKey(ctx, *s, ownDevice(*s, head))
	switch {
	case errors.Is(err, errHelperDoesNotSign):
		sealKey = ""
	case err != nil:
		return false, err
	case sealKey != "" && sealKeyTaken(*s, head)(sealKey):
		return false, errors.New("keys: the signer helper answers a seal key that your policy can't give this device, because it is the point of a key that the policy holds or another read key's seal key, so Tilism Access wrote none")
	}
	if sealKey == s.SealKey {
		return sealKey != "", nil
	}
	s.SealKey = sealKey
	return sealKey != "", Save(dir, *s)
}

// helperSealKey asks the signer of the key that signs here for this device's seal key and returns "" when the helper holds no
// seal key. An answer for a device other than device is refused. A key that signs here and is no exec key is
// [errHelperDoesNotSign], and other helper failures wrap [signer.ErrHelper] or [signer.ErrHelperOutput].
func (a Admin) helperSealKey(ctx context.Context, s State, device string) (string, error) {
	g, label, err := a.sealHelper(ctx, s)
	if err != nil {
		return "", err
	}
	return askSealPub(g, label, device)
}

// sealHelper opens the gate of the signer of the key that signs here, so its pin is checked first, and returns it with that
// key's label. A key that is no exec key, or is a recovery key that signs for want of the admin key, is
// [errHelperDoesNotSign].
func (a Admin) sealHelper(ctx context.Context, s State) (*gate.Gate, string, error) {
	i := s.signerIndex()
	if i < 0 || !s.Keys[i].hasSigner() || !s.Keys[i].Signer.CanBatch() {
		return nil, "", errHelperDoesNotSign
	}
	g, _, err := a.open(ctx, s.Keys[i])
	if err != nil {
		return nil, "", err
	}
	return g, s.Keys[i].Label, nil
}

func askSealPub(g *gate.Gate, label, device string) (string, error) {
	sealKey, err := g.SealPub()
	switch {
	case errors.Is(err, signer.ErrSealPubUnsupported):
		return "", nil
	case err != nil:
		return "", err
	case label != device:
		return "", fmt.Errorf("keys: the signer helper of %q holds the seal key of the read key whose device is %q, and your policy gives this device's read key the device %q, so Tilism Access takes no seal key from the helper", label, label, device)
	}
	return sealKey, nil
}

// ownDevice is the label of this device's read key in the policy that follows head: head's own label, or the label of the key
// that signs here when head lacks it. With no head it is [State.FirstPolicyDevice].
func ownDevice(s State, head *policydoc.Doc) string {
	if head == nil {
		return s.FirstPolicyDevice()
	}
	if r, ok := ownReadKey(s, *head); ok {
		return r.Device
	}
	return s.SignerLabel()
}
