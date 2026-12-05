package keys

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// A recovery key of the head signs on a device only through the recovery signer, which [ChooseRecoveryKey] holds to the head
// before anything is asked and [Admin.OpenRecoverySigner] opens for 1 namespace. A recovery key's signature makes a base, so
// only a policy is signed by one outside `tilism init --recover`.

var (
	ErrRecoveryNoHead      = errors.New("this account has no published policy, so no recovery key of it can sign. Run tilism publish first")
	ErrNotHeadRecoveryKey  = errors.New("that key is not a recovery key of your published policy, so it can't sign for your account")
	errRecoveryNamespace   = errors.New("a recovery key signs only a policy here")
	errRecoveryKeyUnchosen = errors.New("no recovery key was chosen, so nothing was signed")
)

// signsByRecoveryKey reports whether a recovery key may sign documents of namespace on a device: only a policy, whose approval
// shows the keys that the signature keeps.
func signsByRecoveryKey(namespace string) bool { return namespace == policydoc.Namespace }

// RecoveryChoice names the recovery key that signs by Label, File (a key file with its public file beside it) or Call, a
// call's file and passphrase in place of File, because a call asks no passphrase. Both empty is the head's first recovery
// key that the state records, and both given must name 1 key.
type RecoveryChoice struct {
	Label string
	File  string
	Call  CallRecoveryKey
}

func (c RecoveryChoice) file() string {
	if c.Call.Given() {
		return c.Call.file
	}
	return c.File
}

// HeadRecoveryKey is a recovery key of the verified head, chosen for 1 namespace. Only [ChooseRecoveryKey] makes one, so a key
// that [Admin.OpenRecoverySigner] opens has passed its checks.
type HeadRecoveryKey struct {
	k         Key
	pub       ssh.PublicKey
	namespace string
	call      CallRecoveryKey
}

func (r HeadRecoveryKey) Label() string { return r.k.Label }

// ChooseRecoveryKey is the recovery key of head that c names, to sign documents of namespace, and every refusal comes before
// any prompt. It refuses a namespace other than a policy's, a nil head, and a key that is not a recovery key line of head, a
// staged one included. A file is held to [ReadRecoveryFile] before its passphrase is asked.
func ChooseRecoveryKey(s State, head *policydoc.Doc, namespace string, c RecoveryChoice) (HeadRecoveryKey, error) {
	switch {
	case !signsByRecoveryKey(namespace):
		return HeadRecoveryKey{}, fmt.Errorf("%w, not a document of %s", errRecoveryNamespace, canon.Quote([]byte(namespace)))
	case head == nil:
		return HeadRecoveryKey{}, ErrRecoveryNoHead
	}
	k, err := recoveryKeyNamed(s, *head, c)
	if err != nil {
		return HeadRecoveryKey{}, err
	}
	pub, ok := headRecoveryLine(*head, k.Pub)
	if !ok {
		return HeadRecoveryKey{}, fmt.Errorf("%w: %s", ErrNotHeadRecoveryKey, canon.Quote([]byte(k.Label)))
	}
	return HeadRecoveryKey{k: k, pub: pub, namespace: namespace, call: c.Call}, nil
}

// recoveryKeyNamed is the key that c names, before it is held to the head: the file's, else the state's recovery key under
// c.Label, else the first in the head's order whose file this device records.
func recoveryKeyNamed(s State, head policydoc.Doc, c RecoveryChoice) (Key, error) {
	if c.file() != "" {
		return recoveryFileKey(head, c)
	}
	recorded := slices.DeleteFunc(slices.Clone(s.Keys), func(k Key) bool { return k.Kind != kindRecovery })
	if c.Label != "" {
		if i := slices.IndexFunc(recorded, func(k Key) bool { return k.Label == c.Label }); i >= 0 {
			return recorded[i], nil
		}
		return Key{}, fmt.Errorf("%w: this device records no recovery key %s", ErrNotHeadRecoveryKey, canon.Quote([]byte(c.Label)))
	}
	for _, line := range head.RecoveryKeys() {
		if i := slices.IndexFunc(recorded, func(k Key) bool { return k.Pub == line && !k.otherDevices() }); i >= 0 {
			return recorded[i], nil
		}
	}
	return Key{}, fmt.Errorf("%w: this device records none of its recovery keys. Name the file of 1 with --recovery-key", ErrNotHeadRecoveryKey)
}

// recoverySignWay is the way on of a refusal of the file that --recovery-key names. It is in the owner's own run, not a
// recovery, so it never says to run tilism init --recover.
const recoverySignWay = "Run the command again with --recovery-key and the file of a recovery key of your account, with its public file beside it"

// recoveryFileKey is the recovery key of c's file under the label that head gives it. A c.Label that is not that label is
// refused, because the 2 would name 2 keys.
func recoveryFileKey(head policydoc.Doc, c RecoveryChoice) (Key, error) {
	path := c.file()
	found, err := ReadRecoveryFile(path, recoverySignWay)
	if err != nil {
		return Key{}, err
	}
	line := keyLine(found.Pub)
	label := ""
	for _, ak := range head.AdminKeys.All() {
		if ak.Kind == policydoc.KindRecovery && ak.Key == line {
			label = ak.Label
		}
	}
	switch {
	case label == "":
		return Key{}, fmt.Errorf("%w: the key of %s", ErrNotHeadRecoveryKey, path)
	case c.Label != "" && c.Label != label:
		return Key{}, fmt.Errorf("%w: %s is the recovery key %s, not %s", ErrNotHeadRecoveryKey, path, canon.Quote([]byte(label)), canon.Quote([]byte(c.Label)))
	}
	return Key{Label: label, Kind: kindRecovery, Pub: line, Signer: signer.Config{Kind: found.Kind, Path: path}}, nil
}

func headRecoveryLine(head policydoc.Doc, line string) (ssh.PublicKey, bool) {
	if !slices.Contains(head.RecoveryKeys(), line) {
		return nil, false
	}
	pub, err := names.KeyLine(line)
	return pub, err == nil
}

// RecoverySigner signs documents of the 1 namespace that its recovery key was opened for, each verified under the head's line
// of the key before it is returned.
type RecoverySigner struct {
	g   *gate.Gate
	key HeadRecoveryKey
}

// OpenRecoverySigner opens k: a file is asked its passphrase as "recovery key LABEL", up to [recoveryPassphraseTries] times,
// and is held to the key that it was chosen as. A call's file opens under the call's passphrase ([CallRecoveryKey.Open]),
// refusing with [errOtherRecoveryKey] or [ErrCallRecoveryPassphrase]. The passphrase is cleared once it has opened or
// failed.
func (a Admin) OpenRecoverySigner(ctx context.Context, k HeadRecoveryKey) (*RecoverySigner, error) {
	if k.namespace == "" {
		return nil, errRecoveryKeyUnchosen
	}
	g, err := a.openHeadRecoveryKey(ctx, k)
	if err != nil {
		return nil, fmt.Errorf("your recovery key %s did not open, so nothing was signed: %w", canon.Quote([]byte(k.Label())), err)
	}
	return &RecoverySigner{g: g.WithBaseline(gate.Baseline{Published: true}), key: k}, nil
}

func (a Admin) openHeadRecoveryKey(ctx context.Context, k HeadRecoveryKey) (*gate.Gate, error) {
	if !k.call.Given() {
		g, _, err := a.openKeyListSigner(ctx, k.k, "recovery key "+k.Label())
		return g, err
	}
	defer k.call.Clear()
	return k.call.Open(k.pub, runConsoleMove)
}

func (r *RecoverySigner) Label() string { return r.key.Label() }

// Sign returns the armored signature of doc in namespace, which must be the one that r was opened for. The document is
// registered with the gate before it is signed, and the signature is verified under the head's line of the key.
func (r *RecoverySigner) Sign(namespace string, doc []byte) ([]byte, error) {
	if namespace != r.key.namespace {
		return nil, fmt.Errorf("%w: this signer was opened for %s, not %s", errRecoveryNamespace, canon.Quote([]byte(r.key.namespace)), canon.Quote([]byte(namespace)))
	}
	return signVerified(r.g, r.key.pub, r.Label(), namespace, doc)
}
