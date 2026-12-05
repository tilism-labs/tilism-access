package keys

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var errOtherRecoveryKey = errors.New("the recovery key file is not this device's recovery key, so nothing was signed")

// callRun is a run of a call that signs with the recovery key file, which a refusal of the file names in its way on, but for
// [errCallRecoveryPassphrase], which names no run.
type callRun string

const (
	runFinish       callRun = "the finish"
	runFirstPublish callRun = "the first publish"
	runConsoleMove  callRun = "the console move"
)

func (r callRun) way() string {
	return "Run " + string(r) + " again with the recovery key file that the first begin wrote, with its public file beside it"
}

var ErrCallRecoveryPassphrase = errors.New("the recovery key's passphrase does not open its file, so nothing was signed")

var errCallRecoveryFlags = machine.Usage("--recovery-key FILE and --recovery-passphrase-file PATH come together, so nothing was opened")

// CallRecoveryKey is the phone's software recovery key file that a call into the Tilism Access app passes with `--recovery-key
// FILE --recovery-passphrase-file PATH`, and the 1 owner of opening it. A call loads no key file through [signer.Load], which
// would ask a terminal or SSH_ASKPASS, so the passphrase that the app passed opens it here.
type CallRecoveryKey struct {
	file string
	pass []byte
}

var errCallRecoveryPassFiles = machine.Usage("--recovery-passphrase-file comes at most once, so nothing was opened")

// TakeCallRecoveryKey reads and removes every path of passFiles before it checks them, and reads nothing at file, so no
// refusal, a repeated --recovery-passphrase-file's included, leaves a passphrase file on disk. More than 1 path, and a file
// without a path or a path without a file, are usage errors. The caller calls [CallRecoveryKey.Clear] once the run ends.
func TakeCallRecoveryKey(file string, passFiles ...string) (CallRecoveryKey, error) {
	var pass []byte
	var err error
	for i, path := range passFiles {
		if path == "" {
			continue
		}
		taken, terr := takePassphraseFile(path)
		if i == 0 {
			pass, err = taken, terr
			continue
		}
		clear(taken)
	}
	switch {
	case len(passFiles) == 0 || slices.Contains(passFiles, ""):
		clear(pass)
		return CallRecoveryKey{}, errCallRecoveryFlags
	case len(passFiles) > 1:
		clear(pass)
		return CallRecoveryKey{}, errCallRecoveryPassFiles
	case err != nil:
		return CallRecoveryKey{}, err
	case file == "":
		clear(pass)
		return CallRecoveryKey{}, errCallRecoveryFlags
	}
	return CallRecoveryKey{file: file, pass: pass}, nil
}

func (k CallRecoveryKey) Given() bool { return k.file != "" }

func (k CallRecoveryKey) Clear() { clear(k.pass) }

// Open returns the gate over the key of k's file, opened under its passphrase once that key is want, so a file that changed
// after the first read signs nothing. It fails, repeating no byte of either file or the passphrase, with [errOtherRecoveryKey]
// for another key, [ErrCallRecoveryPassphrase] for a wrong passphrase, or the error of [ReadRecoveryFile].
func (k CallRecoveryKey) Open(want ssh.PublicKey, run callRun) (*gate.Gate, error) {
	otherKey := withWay(errOtherRecoveryKey, run.way())
	found, err := ReadRecoveryFile(k.file, run.way())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(found.Pub.Marshal(), want.Marshal()) {
		return nil, otherKey
	}
	raw, err := localstate.ReadRegularFile(k.file, MaxKeyFile)
	if err != nil {
		return nil, withWay(fmt.Errorf("the recovery key's file: %w", err), run.way())
	}
	defer clear(raw)
	if _, err := recoverykey.Check(raw, ssh.MarshalAuthorizedKey(want)); err != nil {
		return nil, otherKey
	}
	key, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, k.pass)
	if err != nil {
		return nil, ErrCallRecoveryPassphrase
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if !bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
		return nil, otherKey
	}
	return gate.New(s), nil
}

// phoneRecoveryKey is the 1 recovery key of s, which a [CallRecoveryKey] must open to. A state with none or more than 1 is
// [errOtherRecoveryKey].
func (s State) phoneRecoveryKey() (ssh.PublicKey, error) {
	var recovery []Key
	for _, k := range s.Keys {
		if k.Kind == kindRecovery {
			recovery = append(recovery, k)
		}
	}
	if len(recovery) != 1 {
		return nil, errOtherRecoveryKey
	}
	pub, err := names.KeyLine(recovery[0].Pub)
	if err != nil {
		return nil, fmt.Errorf("the public key recorded for %s: %w", recovery[0].Label, err)
	}
	return pub, nil
}

// WithCallRecoveryKey is a copy of a whose first key list the phone's recovery key, opened from k against s, signs. The run calls it
// under the owner lock before anything signs, so another key's file or a wrong passphrase ends the run before the owner approves a
// policy it can't finish. For a k with no key file it is a, unchanged.
func (a Admin) WithCallRecoveryKey(s State, k CallRecoveryKey) (Admin, error) {
	if !k.Given() {
		return a, nil
	}
	want, err := s.phoneRecoveryKey()
	if err != nil {
		return Admin{}, err
	}
	g, err := k.Open(want, runFirstPublish)
	if err != nil {
		return Admin{}, err
	}
	a.callRecovery = g
	return a, nil
}
