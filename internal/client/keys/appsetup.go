package keys

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

var errAppKeysOutsideCall = errors.New("the app's keys are recorded only in a call from the tilism app, so nothing was saved. Run tilism init owner with --signer-cmd, --read-signer-cmd, --label and --pub, or in a terminal")

// appKeysStep is the key step of the owner setup in a call into the app, and records the keys that the app's callback answers
// to `pub`, so the key that is recorded is the key that signs. Every `pub` is asked before any key signs, and nothing is saved
// before all 3 signing keys pass their key checks. A device that has an owner key or a read key already is refused, unless they
// are these 4 under these labels, so a second run can't replace its keys in place.
func (a Admin) appKeysStep(ctx context.Context, in machine.SetupInput, s State) error {
	label := in.Owner.Label
	if err := a.checkLabel(label); err != nil {
		return err
	}
	if s.Published {
		return errPublished
	}
	pubs := make([]ssh.PublicKey, 0, len(appKeyRoles))
	for _, role := range appKeyRoles {
		pub, err := a.appPublicKey(ctx, role)
		if err != nil {
			return err
		}
		pubs = append(pubs, pub)
	}
	if err := distinctAppKeys(appKeyRoles, pubs); err != nil {
		return err
	}
	admin, read, recovery := pubs[0], pubs[1], pubs[2:]
	k, resumed := s.keyOf(label, admin)
	switch {
	case resumed && s.ReadKeyStore == appReadKeyStore && sameKey(s.ReadKey, read) && s.holdsAppRecoveryKeys(recovery):
	case !s.waitsFor(waitDeviceKey) || s.ReadKey != "":
		return errOtherKey
	default:
		var err error
		if s, k, err = a.saveAppKeys(ctx, in.Paths.Owner, label, admin, read, recovery); err != nil {
			return err
		}
	}
	return a.keyStepDone(ctx, in, s, k)
}

func (a Admin) appPublicKey(ctx context.Context, role string) (ssh.PublicKey, error) {
	g, err := a.load(ctx, appKeyConfig(role), nil)
	if err != nil {
		return nil, fmt.Errorf("the app's %s key, so nothing was saved: %w", role, err)
	}
	return g.PublicKey(), nil
}

// appKeyChecked is the app's key of role, with public key pub, once it has passed its key check under label. Its signer is
// pinned to pub, so a callback that then answers another key is refused.
func (a Admin) appKeyChecked(ctx context.Context, role, label string, pub ssh.PublicKey) (Key, error) {
	cfg := appKeyConfig(role)
	var err error
	if cfg.Pub, err = signer.Pin(pub); err != nil {
		return Key{}, err
	}
	return a.checked(ctx, label, cfg, keyFileTypes)
}

// saveAppKeys saves the keys by the same [Save], so state.json exists only once it holds them all, and saves each signing key
// only once it has passed its key check.
func (a Admin) saveAppKeys(ctx context.Context, dir, label string, admin, read ssh.PublicKey, recovery []ssh.PublicKey) (State, Key, error) {
	k, err := a.appKeyChecked(ctx, appAdminKeyRole, label, admin)
	if err != nil {
		return State{}, Key{}, err
	}
	more := make([]Key, len(recovery))
	for i, pub := range recovery {
		if more[i], err = a.appKeyChecked(ctx, recoveryLabels[i], recoveryLabels[i], pub); err != nil {
			return State{}, Key{}, err
		}
		more[i].Kind = kindRecovery
	}
	s, err := saveWithReadKey(dir, readKeyInStore(keyLine(read), appReadKeyStore), nil, append([]Key{k}, more...)...)
	return s, k, err
}
