package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const maxRecoveryPassphrase = 1024

// The refusals of the phone's flags that need a file or the state exit 2 ([machine.Usage]). None repeats a value.
var (
	errPassphraseFile = machine.Usage("--recovery-passphrase-file names no private file of 1 to 1,024 bytes with no NUL, so nothing was made." +
		" Write the passphrase's exact bytes to a new file of mode 0600 for each run")
	errPhoneFirstBegin = machine.Usage("this device has no keys yet, so its first begin in a call takes --label, --recovery-passphrase-file and --recovery-key-out")
	errPhoneRerunBegin = machine.Usage("this device has its keys already, so a begin again takes no --label, --recovery-passphrase-file or --recovery-key-out, and reuses them")
)

// errRecoveryKeyOutExists is a --recovery-key-out PATH, or PATH.pub, that exists, which the begin never replaces, because it
// may be another account's recovery key.
var errRecoveryKeyOutExists = errors.New("the recovery key's file, or its .pub, is there already, and a recovery key file is never replaced, so nothing was made. Choose a new path")

// takePassphraseFile returns the exact bytes of the private file at path and removes the file that it opened, whatever it
// holds, so that no passphrase stays on disk. A path that it refuses (a link, a directory or another user's file) is left as
// it is. A file that can't be opened or breaks a rule is [errPassphraseFile], and the caller clears the bytes.
func takePassphraseFile(path string) ([]byte, error) {
	f, err := localstate.OpenPrivateFile(path)
	if err != nil {
		return nil, errPassphraseFile
	}
	defer func() { _ = f.Close() }()
	pass, err := io.ReadAll(io.LimitReader(f, maxRecoveryPassphrase+1))
	if rerr := removeOpened(f, path); err == nil {
		err = rerr
	}
	if err != nil || len(pass) == 0 || len(pass) > maxRecoveryPassphrase || bytes.IndexByte(pass, 0) >= 0 {
		clear(pass)
		return nil, errPassphraseFile
	}
	return pass, nil
}

// takePassphraseFiles takes each path in paths through [takePassphraseFile], whatever the others hold, before it holds the
// paths to their rule, so that a repeat leaves no file on disk. A "" is skipped, and more than 1 path is
// [errCallRecoveryPassFiles] with every passphrase cleared. The caller clears the bytes.
func takePassphraseFiles(paths []string) ([]byte, error) {
	var pass []byte
	var err error
	for i, path := range paths {
		if path == "" {
			continue
		}
		taken, takeErr := takePassphraseFile(path)
		if i > 0 {
			clear(taken)
			continue
		}
		pass, err = taken, takeErr
	}
	if len(paths) > 1 {
		clear(pass)
		return nil, errCallRecoveryPassFiles
	}
	return pass, err
}

// DropPassphraseFiles takes every passphrase file in paths as [takePassphraseFiles] does and keeps nothing of them, for a run
// that ended before its own take, so that no refusal leaves a passphrase beside the key file that it unlocks.
func DropPassphraseFiles(paths []string) {
	pass, _ := takePassphraseFiles(paths)
	clear(pass)
}

// removeOpened removes path only while it still names the file that f holds open, judged by comparing their identities
// ([os.SameFile]), so that a file put at path since the open is never removed.
func removeOpened(f *os.File, path string) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	switch {
	case err != nil:
		return err
	case !os.SameFile(opened, named):
		return errors.New("the passphrase file was replaced while it was read")
	}
	return os.Remove(path)
}

// phoneSignUpAnchor takes the device's key and its software recovery key as the admin keys, [FirstThreshold], its read key,
// and the recovery key as the recovery keys. The recovery key signs the claims, so it is among the admin keys, and
// [finishSignUp] holds the signing keys to as many as the admin keys.
func phoneSignUpAnchor(s State) (signUpKeys, error) {
	i := s.signerIndex()
	if i < 0 || s.Keys[i].Kind == kindRecovery {
		return signUpKeys{}, errNoSigner
	}
	k := signUpKeys{admin: []string{s.Keys[i].Pub}, read: []string{s.ReadKey}, threshold: FirstThreshold}
	for _, key := range s.Keys {
		if key.Kind == kindRecovery {
			k.admin = append(k.admin, key.Pub)
			k.recovery = append(k.recovery, key.Pub)
		}
	}
	if err := anchorChecks(s, policydoc.Anchor{Keys: k.admin, Threshold: k.threshold}); err != nil {
		return signUpKeys{}, err
	}
	return k, nil
}

func signUpAnchorOf(s State, inCall bool) (signUpKeys, error) {
	if inCall {
		return phoneSignUpAnchor(s)
	}
	return signUpAnchor(s)
}

var phoneKeyRoles = []string{appAdminKeyRole, appReadKeyRole, recoveryLabels[0]}

// phoneKeys makes the phone's keys for a begin in a call, or reuses them on a rerun. It refuses an existing --recovery-key-out
// PATH or PATH.pub before any key is made, and every key of the anchor exists before the browser opens. The opened recovery
// key is never kept in the state.
func (a Admin) phoneKeys(ctx context.Context, in machine.SetupInput, s State, pass []byte) (State, error) {
	label, out := in.Owner.Label, in.SignUp.KeyOut
	switch held := len(s.Keys) > 0 || s.ReadKey != ""; {
	case held && label != "":
		return State{}, errPhoneRerunBegin
	case held:
		return s, nil
	case label == "":
		return State{}, errPhoneFirstBegin
	}
	if err := a.checkLabel(label); err != nil {
		return State{}, err
	}
	for _, p := range []string{out, out + ".pub"} {
		switch there, err := exists(p); {
		case err != nil:
			return State{}, err
		case there:
			return State{}, errRecoveryKeyOutExists
		}
	}
	admin, err := a.appPublicKey(ctx, appAdminKeyRole)
	if err != nil {
		return State{}, err
	}
	read, err := a.appPublicKey(ctx, appReadKeyRole)
	if err != nil {
		return State{}, err
	}
	sealed, recovery, err := newRecoveryKeyFile(pass)
	if err != nil {
		return State{}, err
	}
	if err := distinctAppKeys(phoneKeyRoles, []ssh.PublicKey{admin, read, recovery}); err != nil {
		return State{}, err
	}
	k, err := a.appKeyChecked(ctx, appAdminKeyRole, label, admin)
	if err != nil {
		return State{}, err
	}
	if err := writeRecoveryKeyFiles(out, sealed, recovery); err != nil {
		return State{}, err
	}
	rk := Key{Label: recoveryLabels[0], Pub: keyLine(recovery), Storage: signer.StorageSoftware, Kind: kindRecovery,
		Signer: signer.Config{Kind: signer.KindFile, Path: out}}
	saved, err := saveWithReadKey(in.Paths.Owner, readKeyInStore(keyLine(read), appReadKeyStore), nil, k, rk)
	if err != nil {
		// Nothing records the files, which this run made, and a rerun would refuse their path.
		return State{}, errors.Join(err, os.Remove(out), os.Remove(out+".pub"))
	}
	return saved, machine.SetState(in.Paths.Mode, machine.Owner, machine.Started)
}

// newRecoveryKeyFile makes a P-256 key and returns its recovery key file, sealed under pass with the label of the first
// recovery key as its comment, and its public key. The private scalar is cleared before it returns.
func newRecoveryKeyFile(pass []byte) ([]byte, ssh.PublicKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	scalar, err := key.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	defer clear(scalar)
	sealed, err := recoverykey.Seal(scalar, pass, recoveryLabels[0])
	if err != nil {
		return nil, nil, fmt.Errorf("the recovery key could not be sealed, so nothing was made: %w", err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	return sealed, pub, nil
}

// writeRecoveryKeyFiles writes the sealed key at path and its public file at path.pub, each new and 0600. A public file that
// can't be written removes the key file that this call wrote, so that no half pair stays.
func writeRecoveryKeyFiles(path string, sealed []byte, pub ssh.PublicKey) error {
	if err := WriteNewKeyFile(path, sealed); err != nil {
		return fmt.Errorf("the recovery key's file can't be written, so nothing was saved: %w", err)
	}
	if err := WriteNewKeyFile(path+".pub", []byte(keyLine(pub)+" "+recoveryLabels[0]+"\n")); err != nil {
		return errors.Join(fmt.Errorf("the recovery key's public file can't be written, so nothing was saved: %w", err), os.Remove(path))
	}
	return nil
}

// phoneSigns opens the recovery key from key before the device's key is asked anything, so that another key's file or a wrong
// passphrase ends the finish with nothing signed and the run kept. The gates come in the anchor's order, the device's key
// first.
func (a Admin) phoneSigns(s State, key CallRecoveryKey) (claimSigner, error) {
	anchor, err := phoneSignUpAnchor(s)
	if err != nil {
		return claimSigner{}, err
	}
	want, err := s.phoneRecoveryKey()
	if err != nil {
		return claimSigner{}, err
	}
	return claimSigner{
		anchor: anchor,
		open: func(ctx context.Context) ([]*gate.Gate, error) {
			recovery, err := key.Open(want, runFinish)
			if err != nil {
				return nil, err
			}
			device, err := a.SigningGate(ctx, s)
			if err != nil {
				return nil, err
			}
			return []*gate.Gate{device, recovery}, nil
		},
		asking: s.Asking("Signing your new account with this device's key and your recovery key."),
	}, nil
}
