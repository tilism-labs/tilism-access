package keys

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var errAppKeysOutsideCall = errors.New("the app's keys are recorded only in a call from the tilism app, so nothing was saved. Run tilism init owner with --signer-cmd, --label and --pub, or in a terminal")

// errAppKeysAreOne is the app answering the same key as its admin key and as its read key. A key has 1 role, because the read
// key signs with no touch and an admin key only with 1.
var errAppKeysAreOne = errors.New("the app answered the same key as its admin key and as its read key, and a key has 1 role, so nothing was saved. The app makes a key of its own for each")

// appKeysStep is the key step of the owner setup in a call into the app, and records the keys that the app's callback answers
// to `pub`, so the key that is recorded is the key that signs. Nothing is saved before the admin key passes its key check. A
// device that has an owner key or a read key already is refused, unless they are these 2 under this label, so a second run
// can't replace its keys in place.
func (a Admin) appKeysStep(ctx context.Context, in machine.SetupInput, s State) error {
	label := in.Owner.Label
	if err := a.checkLabel(label); err != nil {
		return err
	}
	if s.Published {
		return errPublished
	}
	admin, err := a.appPublicKey(ctx, appAdminKeyRole)
	if err != nil {
		return err
	}
	read, err := a.appPublicKey(ctx, appReadKeyRole)
	if err != nil {
		return err
	}
	// [State.add] refuses the pair too, but only after the admin key has signed its check, which costs the owner a Face ID
	// for a setup that can't be saved.
	if sshsig.SecretID(admin) == sshsig.SecretID(read) {
		return errAppKeysAreOne
	}
	k, resumed := s.keyOf(label, admin)
	switch {
	case resumed && s.ReadKeyStore == appReadKeyStore && sameKey(s.ReadKey, read):
	case !s.waitsFor(waitDeviceKey) || s.ReadKey != "":
		return errOtherKey
	default:
		if s, k, err = a.saveAppKeys(ctx, in.Paths.Owner, label, admin, read); err != nil {
			return err
		}
	}
	return a.keyStepDone(ctx, in, s, k)
}

func (a Admin) appPublicKey(ctx context.Context, role string) (ssh.PublicKey, error) {
	g, err := a.load(ctx, appKeyConfig(role))
	if err != nil {
		return nil, fmt.Errorf("the app's %s key, so nothing was saved: %w", role, err)
	}
	return g.PublicKey(), nil
}

// saveAppKeys saves the admin key and the read key by the same [Save], so state.json exists only once it holds both. The
// admin key's callback is pinned to admin before its key check, so a callback that answers another key is refused.
func (a Admin) saveAppKeys(ctx context.Context, dir, label string, admin, read ssh.PublicKey) (State, Key, error) {
	adminCfg := appKeyConfig(appAdminKeyRole)
	var err error
	if adminCfg.Pub, err = signer.Pin(admin); err != nil {
		return State{}, Key{}, err
	}
	k, err := a.checked(ctx, label, adminCfg)
	if err != nil {
		return State{}, Key{}, err
	}
	s, err := saveWithReadKey(dir, k, keyLine(read), appReadKeyStore)
	return s, k, err
}
