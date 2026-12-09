package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const recoverCommand = "tilism init --recover"

const recoverWay = "Run " + recoverCommand + " again with the file of your recovery key and its public file"

const recoveringLabel = "backup"

// RecoveryKey is the recovery key that file and file+".pub" hold, which a device with no state recovers an account from. A plain
// file is never accepted as an admin key, and the key signs a check that proves what the file opens to is the key that its
// public file and its header name.
func (a Admin) RecoveryKey(ctx context.Context, file string) (Key, error) {
	a.command = recoverCommand
	found, err := ReadRecoveryFile(file, recoverWay)
	if err != nil {
		return Key{}, err
	}
	k, err := a.checked(ctx, recoveringLabel, signer.Config{Kind: found.Kind, Path: file}, names.RecoveryKeyFile)
	if err != nil {
		return Key{}, err
	}
	if k.Pub != keyLine(found.Pub) {
		return Key{}, fmt.Errorf("%s.pub holds another key than %s does. Run %s again with the public file that was made with the key", file, file, a.command)
	}
	return k, nil
}

// RecoveryFile is what [ReadRecoveryFile] found in a recovery key's files: the key that its public file holds, and the kind
// of the signer that opens the key file.
type RecoveryFile struct {
	Pub  ssh.PublicKey
	Kind string
}

// ReadRecoveryFile reads file and file+".pub" once and returns the key and the kind of signer that they hold, so a caller
// decides the kind it refuses and the signer from the same read. Its errors name the paths and end with way, the caller's own
// next step ([withWay]). The public file is read first, and an error after it still returns its key and kind.
func ReadRecoveryFile(file, way string) (RecoveryFile, error) {
	pubRaw, pub, err := readPublicFile(file + ".pub")
	if err != nil {
		return RecoveryFile{}, withWay(err, way)
	}
	named := RecoveryFile{Pub: pub, Kind: kindNamedBy(pub)}
	raw, err := localstate.ReadRegularFile(file, MaxKeyFile)
	if err != nil {
		return named, withWay(fmt.Errorf("the key file: %w", err), way)
	}
	defer clear(raw)
	kind, err := checkBackupFile(file, raw, pubRaw, pub)
	if err != nil {
		return named, withWay(err, way)
	}
	return RecoveryFile{Pub: pub, Kind: kind}, nil
}

// withWay is err followed by way, the sentence that says what to do about it. An empty way adds nothing, for a caller that
// words the refusal itself.
func withWay(err error, way string) error {
	if way == "" {
		return err
	}
	return fmt.Errorf("%w. %s", err, way)
}

// checkBackupFile holds raw and pubRaw, the bytes of the recovery key's file and its public file, to what a recovery key's file
// is, before anything asks for its passphrase, and returns the kind of the signer that opens it. It is the 1 rule of both reads
// of the files. Its errors have no way on, which the caller adds ([withWay]).
func checkBackupFile(file string, raw, pubRaw []byte, pub ssh.PublicKey) (string, error) {
	if kindNamedBy(pub) == signer.KindSK {
		if err := requireEncryptedBytes(raw); err != nil {
			return "", fmt.Errorf("the key file %s is not encrypted: %w. A recovery key is kept under a passphrase, and a plain file is never taken as an admin key", file, err)
		}
		return signer.KindSK, nil
	}
	if _, err := recoverykey.Check(raw, pubRaw); err != nil {
		return "", fmt.Errorf("the key file %s is not a recovery key file that Tilism Access reads: %w", file, err)
	}
	return signer.KindFile, nil
}

func kindNamedBy(pub ssh.PublicKey) string {
	if strings.HasPrefix(pub.Type(), "sk-") {
		return signer.KindSK
	}
	return signer.KindFile
}

// readPublicFile reads path, a regular file that is no link, and returns its bytes and its 1 public key.
func readPublicFile(path string) ([]byte, ssh.PublicKey, error) {
	raw, err := localstate.ReadRegularFile(path, names.MaxKeyLine+2)
	if err != nil {
		return nil, nil, fmt.Errorf("the public key file: %w", err)
	}
	pub, err := parseKeyLine(raw, path)
	return raw, pub, err
}

// RecoveredState places the recovery key k in dir under the label that the policy gives it and returns the state of the
// recovered device, for the caller to complete and save. A kind other than `sk` or `recovery` is refused before a file is
// written, and a pair already there is kept only when its bytes match, so a run that a crash cut short runs again. The caller
// holds the owner lock.
func (a Admin) RecoveredState(ctx context.Context, dir string, k Key, admin policydoc.AdminKey, acct Account, head policydoc.Doc) (State, error) {
	a.command = recoverCommand
	k, err := recoveryKeyAs(k, admin)
	if err != nil {
		return State{}, err
	}
	priv, pub, err := a.recoveryFiles(k)
	if err != nil {
		return State{}, err
	}
	defer clear(priv)
	path := filepath.Join(dir, keysDir, k.Label)
	for _, c := range []struct {
		dst   string
		raw   []byte
		limit int64
	}{{path, priv, MaxKeyFile}, {path + ".pub", pub, names.MaxKeyLine + 2}} {
		if err := keepCopy(c.dst, c.raw, c.limit); err != nil {
			return State{}, err
		}
	}
	k.Signer.Path = path
	store, err := a.readKeyStore(ctx, dir, State{})
	if err != nil {
		return State{}, err
	}
	// The passphrase is forgotten after a failure between the seal and the open-back too, which never reaches the store's Open.
	defer keepPassphrase(store)()
	readKey, err := ensureReadKey(ctx, dir, os.Geteuid(), store)
	if err != nil {
		return State{}, err
	}
	s := State{
		Keys: []Key{k}, ReadKey: readKey, ReadKeyStore: store.Name(), ReadKeyStaged: true, RecoveryForm: RecoveryFormTerminal,
		Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin,
	}
	if s.SealKey, err = a.ensureSealKey(ctx, dir, os.Geteuid(), store, sealKeyTaken(s, &head)); err != nil {
		return State{}, err
	}
	return s, nil
}

// recoveryKeyAs is k under the label and kind of admin, the head's entry for it, because the policy and not this device names
// the key. A kind other than the one [backupKindOf] gives is refused, and so is a label that no key may have.
func recoveryKeyAs(k Key, admin policydoc.AdminKey) (Key, error) {
	if !names.ValidAccount(admin.Label) {
		return Key{}, fmt.Errorf("the policy gives the key a name that no key may have, %s, so nothing was written", canon.Quote([]byte(admin.Label)))
	}
	if want := backupKindOf(k); admin.Kind != want {
		return Key{}, fmt.Errorf("the policy lists %s as a key of kind %q, and a recovery key that is held like this one is kind %q, so a recovery can't use it as one. Run %s with the file of your recovery key",
			admin.Label, admin.Kind, want, recoverCommand)
	}
	k.Label, k.Kind = admin.Label, admin.Kind
	return k, nil
}

var appRecoveryPrompt = recoveryPrompt{name: "recovery key", retry: "That passphrase does not open the recovery key."}

// AppRecoveryKey is the recovery key in file for the app's form of `tilism init --recover`, whose signer kind and key come from
// found, the 1 read of [ReadRecoveryFile]. A file that opens to another key than found's is refused, and the key's signer is
// the file itself because the form copies no file.
func (a Admin) AppRecoveryKey(ctx context.Context, file string, found RecoveryFile) (Key, error) {
	a.command = recoverCommand
	path, err := filepath.Abs(file)
	if err != nil {
		return Key{}, fmt.Errorf("the path of the recovery key file: %w", err)
	}
	// [Admin.checked] loads the signer once, through a.load, so the copy that it is given asks through the 1 loop of a recovery
	// key file's passphrase.
	asking := a
	asking.load = func(ctx context.Context, c signer.Config, _ signer.Ask) (*gate.Gate, error) {
		return a.askRecoveryPassphrase(ctx, path, appRecoveryPrompt, func(ask signer.Ask) (*gate.Gate, error) { return a.load(ctx, c, ask) })
	}
	k, err := asking.checked(ctx, recoveringLabel, signer.Config{Kind: found.Kind, Path: path}, names.RecoveryKeyFile)
	if err != nil {
		return Key{}, appRecoveryOpenRefusal(path, err)
	}
	if k.Pub != keyLine(found.Pub) {
		return Key{}, fmt.Errorf("%s opens to another key than its public file holds. Run %s again with the public file that was made with the key", path, a.command)
	}
	return k, nil
}

// AppRecoveryTokens is the [ReadKey] whose read tokens the recovery key k signs for a run of the app's recovery, while no
// policy holds this device's read key. The tokens share 1 opening of the file and 1 token cache, and the file is held to
// the key that k records.
func (a Admin) AppRecoveryTokens(ctx context.Context, k Key) (*ReadKey, error) {
	g, _, err := a.openRecoveryFile(ctx, k, appRecoveryPrompt)
	if err != nil {
		return nil, appRecoveryOpenRefusal(k.Signer.Path, err)
	}
	return a.adminReadKey(g), nil
}

// AppRecoveryGate is the gate of the recovery key k for what 1 opening of its file signs in the app's recovery, and each call
// asks the passphrase again. Its baseline is a published policy, because otherwise the gate would refuse every policy and
// record.
func (a Admin) AppRecoveryGate(ctx context.Context, k Key) (*gate.Gate, error) {
	g, _, err := a.openRecoveryFile(ctx, k, appRecoveryPrompt)
	if err != nil {
		return nil, appRecoveryOpenRefusal(k.Signer.Path, err)
	}
	return g.WithBaseline(gate.Baseline{Published: true}), nil
}

// appRecoveryOpenRefusal is the error of the recovery key file at path when an opening of the app's recovery failed: 3 wrong
// passphrases say so with the path, and any other error is said as it is.
func appRecoveryOpenRefusal(path string, err error) error {
	if errors.Is(err, ErrPassphraseWrong) {
		return fmt.Errorf("%w for the key file %s, so the recovery key signed nothing more. Find the passphrase that was saved with the recovery key, and recover again", err, path)
	}
	return fmt.Errorf("the recovery key file %s did not sign: %w", path, err)
}

// RecoveredAppState is the state that the app's form of `tilism init --recover` writes for a device that recovers account
// acct: own's admin key and read helper, both staged, and recovery under the label and kind of admin. It writes nothing and
// makes no seal key, because the app's helper holds the seal key.
func RecoveredAppState(own AppRecoveryKeys, recovery Key, admin policydoc.AdminKey, acct Account) (State, error) {
	recovery, err := recoveryKeyAs(recovery, admin)
	if err != nil {
		return State{}, err
	}
	app := own.Admin
	app.Staged = true
	s := State{Keys: []Key{app, recovery}, ReadKeyStaged: true, RecoveryForm: RecoveryFormApp, Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin}
	s.SetReadHelper(own.Read)
	return s, nil
}

// IsTerminalRecovery reports whether s is the state that the terminal's form of a recovery of acct from recovery wrote: a
// recovery's state with a read key that no signer helper holds. Only such a state is taken over ([State.AppTakeover]).
func (s State) IsTerminalRecovery(acct Account, recovery ssh.PublicKey) bool {
	ok, err := s.recoveredFrom(acct, recovery)
	return err == nil && ok && s.RecoveryForm == RecoveryFormTerminal && s.ReadKey != "" && s.ReadKeyStore != helperReadKeyStore
}

// AppTakeover is s as the app's form writes it when it takes over the terminal's recovery: own's admin key is staged with the
// recovery key under admin's label and kind, and the terminal's sealed read key and seal key leave the state. The caller follows
// the head ([State.Follow]), saves, and then ends the terminal's keys ([Admin.RetireDevice] of s).
func (s State) AppTakeover(own AppRecoveryKeys, recovery Key, admin policydoc.AdminKey) (State, error) {
	if s.RecoveryForm != RecoveryFormTerminal {
		return State{}, fmt.Errorf("keys: a state of the recovery form %q is not the terminal's, so nothing was taken over", s.RecoveryForm)
	}
	app, err := RecoveredAppState(own, recovery, admin, s.Account())
	if err != nil {
		return State{}, err
	}
	s.Keys, s.ReadKey, s.ReadKeyStore, s.ReadKeySigner = app.Keys, app.ReadKey, app.ReadKeyStore, app.ReadKeySigner
	s.SealKey, s.ReadKeyStaged, s.RecoveryForm = app.SealKey, app.ReadKeyStaged, app.RecoveryForm
	s.Removing, s.Require = nil, 0
	return s, nil
}

// AppKey is the admin key of a state of the app's recovery ([RecoveredAppState]) when it is pub under label: a key that a signer
// helper here signs with. It is false for any other key, another device's included.
func (s State) AppKey(label string, pub ssh.PublicKey) (Key, bool) {
	k, ok := s.keyOf(label, pub)
	return k, ok && k.Signer.Kind == signer.KindExec
}

// PinnedAppKey is the admin key that step 2 of the app's recovery pinned in s, whatever label and line the flags of a later run
// give. It is false for a state that holds none.
func (s State) PinnedAppKey() (Key, bool) {
	i := slices.IndexFunc(s.Keys, func(k Key) bool { return k.Signer.Kind == signer.KindExec })
	if i < 0 {
		return Key{}, false
	}
	return s.Keys[i], true
}

// LabelWaited reports whether the head that a state of the app's recovery holds is step 6's `label` wait for app. The state's
// labels can't tell, because a key keeps its label there when a head relabels it.
type LabelWaited func(app Key) (bool, error)

// answerLabelWait is s with the app's key pub under label, for a rerun that answers step 6's `label` wait with another --label,
// which waited decides. It is false when s has no app key pub, when a policy holds that key, or when its head is no such wait,
// and s is not changed.
func (s State) answerLabelWait(label string, pub ssh.PublicKey, waited LabelWaited) (State, Key, bool, error) {
	i := slices.IndexFunc(s.Keys, func(k Key) bool { return k.Staged && k.Signer.Kind == signer.KindExec && sameKey(k.Pub, pub) })
	if i < 0 {
		return State{}, Key{}, false, nil
	}
	ok, err := waited(s.Keys[i])
	if err != nil || !ok {
		return State{}, Key{}, false, err
	}
	s.Keys = slices.Clone(s.Keys)
	s.Keys[i].Label = label
	return s, s.Keys[i], true, nil
}

// backupKindOf is the policydoc kind of a recovery key held as k is: `sk` for a security key's handle and `recovery`
// for a key file.
func backupKindOf(k Key) string {
	if k.Signer.Kind == signer.KindSK {
		return signer.StorageSK
	}
	return kindRecovery
}

// recoveryFiles reads the recovery key's file and its public file again and holds them to what [Admin.RecoveryKey] checked,
// so a file swapped since the check is refused and never copied. The caller clears priv.
func (a Admin) recoveryFiles(k Key) (priv, pub []byte, err error) {
	file := k.Signer.Path
	if priv, err = localstate.ReadRegularFile(file, MaxKeyFile); err != nil {
		return nil, nil, fmt.Errorf("the recovery key's file: %w", err)
	}
	pub, got, err := readPublicFile(file + ".pub")
	switch {
	case err != nil:
		clear(priv)
		return nil, nil, withWay(err, recoverWay)
	case keyLine(got) != k.Pub:
		clear(priv)
		return nil, nil, fmt.Errorf("%s.pub holds another key than the one that was checked, so it was changed after the check. Run %s again with the public file that was made with the key", file, a.command)
	}
	if _, err := checkBackupFile(file, priv, pub, got); err != nil {
		clear(priv)
		return nil, nil, withWay(fmt.Errorf("%s was changed after it was checked: %w", file, err), recoverWay)
	}
	return priv, pub, nil
}

// keepCopy makes dst hold raw, which is at most limit bytes, and leaves a dst that already holds raw. Any other dst is
// refused and never replaced, because it is a key that this device holds.
func keepCopy(dst string, raw []byte, limit int64) error {
	have, err := localstate.ReadRegularFile(dst, limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return localstate.WriteFile(dst, raw)
	case err != nil:
		return fmt.Errorf("a key file that is already there can't be used: %w. Move it away and run %s again", err, recoverCommand)
	case !bytes.Equal(have, raw):
		clear(have)
		return fmt.Errorf("%s is there, and it is not the key of the file that you gave. Move it away, or use another state directory (tilism --state DIR), and run %s again", dst, recoverCommand)
	}
	clear(have)
	return nil
}

var errSetupCutShort = errors.New("this device began setting up this account with tilism init owner and did not publish its first policy. Run tilism init owner to finish it, or use another state directory (tilism --state DIR) to recover the account there")

var errHelperReadKeyState = errors.New("this device's read key is held by a signer helper, as the Tilism Access app's recovery records it, and a recovery in the terminal never takes such a state over, so nothing was written. Finish the recovery in the app, or use another state directory (tilism --state DIR) to recover in the terminal")

var errOtherReadKeyState = errors.New("this device holds a read key that no signer helper holds, and the app's recovery takes over no such state but the one that a recovery in the terminal writes, so nothing was written. Finish that recovery with tilism init --recover --key FILE in the terminal, or use another state directory (tilism --state DIR) to recover with the app")

// CheckRecoverable reports whether this state is what a recovery of acct from backup would make (done), so that a run cut short
// is finished, and is nil for a directory with no state. A recovery's state whose read key a signer helper holds is the app's
// recovery's and is [errHelperReadKeyState]. A state that was never a recovery keeps its own refusal.
func (s State) CheckRecoverable(acct Account, backup ssh.PublicKey) (done bool, err error) {
	if done, err = s.recoveredFrom(acct, backup); err != nil || !done {
		return false, err
	}
	if s.ReadKeyStore == helperReadKeyStore {
		return false, errHelperReadKeyState
	}
	return true, nil
}

// CheckAppRecoverable is [State.CheckRecoverable] for the app's form of `tilism init --recover`: it reports whether this state
// is what that form's step 5 writes, so that a rerun goes on at step 6 (resumed), and is nil for a directory with no state. A
// recovery's state with a read key that no signer helper holds is [errOtherReadKeyState]. The form takes the terminal's state
// over before it asks this ([State.IsTerminalRecovery]).
func (s State) CheckAppRecoverable(acct Account, recovery ssh.PublicKey) (resumed bool, err error) {
	if resumed, err = s.recoveredFrom(acct, recovery); err != nil || !resumed {
		return false, err
	}
	if s.ReadKey != "" && s.ReadKeyStore != helperReadKeyStore {
		return false, errOtherReadKeyState
	}
	return true, nil
}

// recoveredFrom is the part of whether this state is a recovery of acct from backup that both forms share, false and nil for a
// directory with no state. Only a state with a head is one, an owner setup cut short before its first publish is
// [errSetupCutShort], and any other state is [errAccountSet].
func (s State) recoveredFrom(acct Account, backup ssh.PublicKey) (bool, error) {
	if s.Tenant == "" && len(s.Keys) == 0 && s.ReadKey == "" {
		return false, nil
	}
	id := sshsig.SecretID(backup)
	if !s.OfAccount(acct) || !slices.ContainsFunc(s.Keys, func(k Key) bool { return secretID(k.Pub) == id }) {
		return false, errAccountSet
	}
	if s.Head == nil {
		return false, errSetupCutShort
	}
	return true, nil
}
