package keys

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

var errAppKeysOutsideCall = errors.New("the app's keys are recorded only in a call from the Tilism Access app, so nothing was saved. Run tilism init owner with --signer-cmd, --read-signer-cmd, --label and --pub, or in a terminal")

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

// appKeyChecked is the app's key of role, whose public key is pub, once it has passed its key check ([Admin.checked]) under
// label. Its signer is [pinnedAppKey].
func (a Admin) appKeyChecked(ctx context.Context, role, label string, pub ssh.PublicKey) (Key, error) {
	cfg, err := pinnedAppKey(role, pub)
	if err != nil {
		return Key{}, err
	}
	return a.checked(ctx, label, cfg, keyFileTypes)
}

// pinnedAppKey pins the app's key of role to pub before it signs, so that a callback that answers another key then is refused.
func pinnedAppKey(role string, pub ssh.PublicKey) (signer.Config, error) {
	cfg := appKeyConfig(role)
	var err error
	if cfg.Pub, err = signer.Pin(pub); err != nil {
		return signer.Config{}, err
	}
	return cfg, nil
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

// AppRecoveryKeys are the 2 keys of a device that the app's form of `tilism init --recover` recovers onto: Admin is the
// helper of --signer-cmd pinned to the app's key, and Read is the helper of --read-signer-cmd, pinned to the key that it
// answered.
type AppRecoveryKeys struct {
	Admin Key
	Read  ReadHelper
}

// PinAppRecoveryKeys pins the helper of flags.SignerCmd to pub and the read key to the first `pub` answer of flags.ReadSignerCmd,
// and holds the 2 to be 2 keys, before the admin key signs. When resumed, both keys must be the ones that s holds, and the admin
// key gets no second key check. The only change a rerun may make is the admin key's label, when it answers the `label` wait, and
// any other admin key or label is [errOtherKey].
func (a Admin) PinAppRecoveryKeys(ctx context.Context, dir string, flags machine.OwnerKey, pub ssh.PublicKey, s State, resumed bool, waited LabelWaited) (AppRecoveryKeys, error) {
	a.command = recoverCommand
	cfg, err := a.pinSignerCmd(flags.SignerCmd, pub)
	if err != nil {
		return AppRecoveryKeys{}, err
	}
	read, err := a.PinReadHelper(ctx, flags.ReadSignerCmd)
	if err != nil {
		return AppRecoveryKeys{}, err
	}
	if err := distinctAppKeys(appKeyRoles[:2], []ssh.PublicKey{pub, read.Pub()}); err != nil {
		return AppRecoveryKeys{}, err
	}
	if !resumed {
		k, err := a.checked(ctx, flags.Label, cfg, keyFileTypes)
		if err != nil {
			return AppRecoveryKeys{}, err
		}
		return AppRecoveryKeys{Admin: k, Read: read}, nil
	}
	k, ok := s.AppKey(flags.Label, pub)
	answered := !ok
	if answered {
		if s, k, ok, err = s.answerLabelWait(flags.Label, pub, waited); err != nil {
			return AppRecoveryKeys{}, err
		}
	}
	switch {
	case !ok:
		return AppRecoveryKeys{}, errOtherKey
	case !s.holdsReadHelper(read):
		return AppRecoveryKeys{}, errOtherReadKey
	}
	if _, err := a.load(ctx, cfg, nil); err != nil {
		return AppRecoveryKeys{}, fmt.Errorf("the app's signer helper: %w", err)
	}
	// Every later step of the run reads the state from its file, so the new label is saved here, once the helper has answered
	// to its pin.
	if answered {
		if err := Saved(a.Err, Save(dir, s)); err != nil {
			return AppRecoveryKeys{}, err
		}
	}
	return AppRecoveryKeys{Admin: k, Read: read}, nil
}

const joinCommand = "tilism init --device-token-file"

// JoinKeys are the 2 keys of a device that joins its owner's account by a device token, pinned before anything is saved.
// Admin is pinned to AdminPub, and Read is the helper of --read-signer-cmd on the Mac and the zero value in a call, where
// the app holds the read key.
type JoinKeys struct {
	Admin    signer.Config
	AdminPub ssh.PublicKey
	ReadPub  ssh.PublicKey
	Read     ReadHelper
}

// PinJoinKeys returns the keys pinned for a device joining acct and the gate over the admin key's signer, which the caller asks
// `follow` before anything else. A state the form could not have written, with another account, another holder's read key or
// another admin key, is refused before the helper that would show it runs. It signs nothing.
func (a Admin) PinJoinKeys(ctx context.Context, flags machine.OwnerKey, acct Account, s State) (JoinKeys, *gate.Gate, error) {
	a.command = joinCommand
	readStore := helperReadKeyStore
	if flags.App {
		readStore = appReadKeyStore
	}
	if err := s.checkJoinAccount(acct); err != nil {
		return JoinKeys{}, nil, err
	}
	if s.ReadKey != "" && s.ReadKeyStore != readStore {
		return JoinKeys{}, nil, errOtherReadKey
	}
	admin, err := a.joinAdminKey(ctx, flags)
	if err != nil {
		return JoinKeys{}, nil, err
	}
	if slices.ContainsFunc(s.Keys, func(k Key) bool { return !sameKey(k.Pub, admin) }) {
		return JoinKeys{}, nil, errOtherKey
	}
	k, err := a.pinJoinKeys(ctx, flags, admin)
	if err != nil {
		return JoinKeys{}, nil, err
	}
	if err := distinctAppKeys(appKeyRoles[:2], []ssh.PublicKey{k.AdminPub, k.ReadPub}); err != nil {
		return JoinKeys{}, nil, err
	}
	if s.ReadKey != "" && !sameKey(s.ReadKey, k.ReadPub) {
		return JoinKeys{}, nil, errOtherReadKey
	}
	g, err := a.load(ctx, k.Admin, nil)
	if err != nil {
		return JoinKeys{}, nil, fmt.Errorf("the admin key's signer: %w", err)
	}
	return k, g, nil
}

func (a Admin) joinAdminKey(ctx context.Context, flags machine.OwnerKey) (ssh.PublicKey, error) {
	if flags.App {
		return a.appPublicKey(ctx, appAdminKeyRole)
	}
	return readKeyLine(flags.Pub)
}

func (a Admin) pinJoinKeys(ctx context.Context, flags machine.OwnerKey, admin ssh.PublicKey) (JoinKeys, error) {
	if flags.App {
		cfg, err := pinnedAppKey(appAdminKeyRole, admin)
		if err != nil {
			return JoinKeys{}, err
		}
		read, err := a.appPublicKey(ctx, appReadKeyRole)
		if err != nil {
			return JoinKeys{}, err
		}
		return JoinKeys{Admin: cfg, AdminPub: admin, ReadPub: read}, nil
	}
	cfg, err := a.pinSignerCmd(flags.SignerCmd, admin)
	if err != nil {
		return JoinKeys{}, err
	}
	read, err := a.PinReadHelper(ctx, flags.ReadSignerCmd)
	if err != nil {
		return JoinKeys{}, err
	}
	return JoinKeys{Admin: cfg, AdminPub: admin, ReadPub: read.Pub(), Read: read}, nil
}

// JoinKey is the admin key of k as state.json records it for the device-token form, called label and held as its signer
// declares. It signs nothing, because the join's own signature is the key's check.
func (a Admin) JoinKey(ctx context.Context, label string, k JoinKeys, g *gate.Gate) (Key, error) {
	return a.describe(ctx, label, k.Admin, g, keyFileTypes)
}

// SaveJoinKeys saves the admin key and the read key of the device-token form in the owner state in dir, in 1 write. The
// read key is not staged, because the device signs its first read token only once the head holds it. The caller holds
// the owner lock and has had [Admin.PinJoinKeys] refuse a state that holds other keys.
func SaveJoinKeys(dir string, key Key, k JoinKeys) error {
	s, err := Load(dir)
	if err != nil {
		return err
	}
	if s.holdsJoinKeys(key.Label, k.AdminPub) {
		return nil
	}
	record := readKeyInStore(keyLine(k.ReadPub), appReadKeyStore)
	if k.Read.Pub() != nil {
		record = func(s *State) { s.SetReadHelper(k.Read) }
	}
	_, err = saveWithReadKey(dir, record, nil, key)
	return err
}

var errJoinAccountSet = errors.New("this device already belongs to another account than this token's, and a token can't change that, so nothing was written")

// checkJoinAccount returns [errJoinAccountSet] when s belongs to an account other than acct, and nil when it belongs to none or
// to acct. The refusal names the recorded account by its tenant and URL, because the owner's next token has to be of that
// account.
func (s State) checkJoinAccount(acct Account) error {
	if s.Tenant != "" && (Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin}) != acct {
		return fmt.Errorf("%w. It belongs to the tenant %s at %s, which an earlier device token named, so join with a device token of that account", errJoinAccountSet, s.Tenant, s.CoordinatorURL)
	}
	return nil
}

func (s State) holdsJoinKeys(label string, admin ssh.PublicKey) bool {
	_, held := s.keyOf(label, admin)
	return held && s.ReadKey != ""
}
