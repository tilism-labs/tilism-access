package keys

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// keyCheckNamespace is the SSHSIG namespace of a key check. Only the tool that makes a check reads its signature.
const keyCheckNamespace = "tlmaccess-key-check"

const checkMessagePrefix = keyCheckNamespace + "\n"

var errNoKeys = errors.New("this machine has no admin keys. To make it an owner device, run: tilism mode add owner")

// Admin is what the key commands and the owner setup work on. A command copies the Admin that [New] returns and fills
// in the fields that belong to that command.
type Admin struct {
	Getenv   func(string) string
	Terminal bool
	// StderrTerminal is whether Err is a terminal. The backup passphrase is shown on Err and nowhere else, because a
	// redirected Err would keep it in a file.
	StderrTerminal bool

	// SSHHome is the home directory that the password database gives the user, where ssh reads ~/.ssh/config. Only the binary
	// sets it, so a test never reaches a real home, and the setup offers its Include line only when it is set.
	SSHHome func() (string, error)

	State string
	In    io.Reader
	Out   io.Writer
	Err   io.Writer

	// LockWait is how long a command that changes owner state waits for another command's lock ([DefaultLockWait] when 0),
	// and is a test seam.
	LockWait time.Duration

	// command is what the key step's refusals tell the person to run again.
	command string

	// load makes the gate over the signer of a key config, and a raw signer never leaves it. It is unexported so that
	// the only callers are [Admin.open], which pins the key it loads, and [Admin.checked].
	load func(ctx context.Context, c signer.Config, ask signer.Ask) (*gate.Gate, error)

	// shared is the read key that [Admin.ShareTokens] keeps for 1 run. It is a pointer so that every copy of the Admin that
	// the run makes shares it.
	shared *sharedTokens

	callRecovery *gate.Gate

	// Keygen makes the key file and the public half of a key of kind, signer.KindSK or signer.KindFile, at path, and a
	// passphrase that is not empty encrypts the file. It is a test seam, and nil means the real ssh-keygen on this
	// Admin's streams.
	Keygen func(ctx context.Context, kind, path, label, passphrase string) error
	// Passphrase answers a question for a passphrase, after showing prompt, and nil means [signer.ReadPassphrase] on
	// this Admin's Terminal and Getenv. The caller zeroes what it returns.
	Passphrase func(prompt string) ([]byte, error)
	Now        func() time.Time
	// Stores finds the store that seals the read key, and is a test seam: nil means [secretstore.System].
	Stores secretstore.Finder
	// SealKeys draws a new seal key, and is a test seam: nil means a P-256 key from crypto/rand.
	SealKeys func() (*ecdh.PrivateKey, error)
	// StartReadAgent starts the holder of the unlocked read key for the owner state directory ownerDir, and nil means
	// [readagent.Start] with this program. The caller clears key.
	StartReadAgent func(ctx context.Context, getenv func(string) string, ownerDir string, pub ssh.PublicKey, key []byte) error
	// StartLoginAgent starts the holder of the owner's login key at sock, and nil means [readagent.StartAt] with this
	// program as "login-agent". The caller clears key.
	StartLoginAgent func(ctx context.Context, sock string, pub ssh.PublicKey, key []byte) error
}

func New(getenv func(string) string) Admin {
	return Admin{Getenv: getenv, load: gate.LoadAsking, Now: time.Now}
}

func (a Admin) askPassphrase(ctx context.Context, prompt string) ([]byte, error) {
	if a.Passphrase != nil {
		return a.Passphrase(prompt)
	}
	return signer.ReadPassphrase(ctx, prompt, a.Terminal, a.Getenv)
}

func (a Admin) paths() (localstate.Paths, error) { return localstate.Resolve(a.Getenv, a.State, "") }

func (a Admin) say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

// open loads the gate over k's signer and refuses one whose public key is not the one state.json records for k, which is
// the place where a swapped sk public file is caught. A key file must still ask for its passphrase, so a passphrase
// taken off since the key was saved does not go unnoticed.
func (a Admin) open(ctx context.Context, k Key) (*gate.Gate, ssh.PublicKey, error) {
	return a.openAsking(ctx, k, nil)
}

// openAsking is [Admin.open] with ask for the passphrase of a key file ([signer.LoadAsking]), and a nil ask asks as
// [signer.Load] does.
func (a Admin) openAsking(ctx context.Context, k Key, ask signer.Ask) (*gate.Gate, ssh.PublicKey, error) {
	pub, err := names.KeyLine(k.Pub)
	if err != nil {
		return nil, nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
	}
	// A call into the app opens no file that the state names, so its refusal comes before the key file's check.
	if err := signer.CheckCallbackConfig(ctx, k.Signer); err != nil {
		return nil, nil, err
	}
	if mustBeEncrypted(k.Signer.Kind, false) {
		switch err := requireEncrypted(k.Signer.Path); {
		case errors.Is(err, errNotEncrypted):
			return nil, nil, fmt.Errorf("the key file of %s: %w. An admin key file must ask for a passphrase, so put one back with ssh-keygen -p -f %s", k.Label, err, k.Signer.Path)
		case err != nil:
			return nil, nil, fmt.Errorf("the key file of %s can't be read: %w", k.Label, err)
		}
	}
	g, err := a.load(ctx, k.Signer, ask)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(g.PublicKey().Marshal(), pub.Marshal()) {
		return nil, nil, fmt.Errorf("the signer for %s holds %s, not the key recorded for it, %s", k.Label,
			ssh.FingerprintSHA256(g.PublicKey()), ssh.FingerprintSHA256(pub))
	}
	return g.WithConfig(k.Signer), pub, nil
}

var errNoSigner = errors.New("none of this device's admin keys can sign here: the others are another device's, or one that is being revoked, or a key that waits for your next publish and can't sign it. Run tilism mode add owner on a device that holds a key")

// SigningGate opens the gate over the first admin key that this device holds a signer for, that is not [Key.Staged] and not
// being revoked, and only when there is none the recovery key. A staged key is in no published policy, so a policy it signs is
// refused.
func (a Admin) SigningGate(ctx context.Context, s State) (*gate.Gate, error) {
	i := s.signerIndex()
	if i < 0 {
		return nil, errNoSigner
	}
	g, _, err := a.open(ctx, s.Keys[i])
	if err != nil {
		return nil, err
	}
	return g.WithBaseline(gate.Baseline{Published: s.Published, NewAccount: s.NewAccount}), nil
}

var errNoAppKey = errors.New("the owner state holds no admin key of a signer helper, so it is not the state of the app's recovery, and nothing was signed")

// AppKeyGate opens the gate over the app's admin key that s pinned ([State.PinnedAppKey]) for the recovery publish, which
// [Admin.SigningGate] can't open because the key is staged. It takes the state and not a key, so that it opens no other key.
func (a Admin) AppKeyGate(ctx context.Context, s State) (AppGate, error) {
	k, ok := s.PinnedAppKey()
	if !ok {
		return AppGate{}, errNoAppKey
	}
	g, _, err := a.open(ctx, k)
	if err != nil {
		return AppGate{}, err
	}
	return AppGate{g: g.WithBaseline(gate.Baseline{Published: true}), label: k.Label, s: s}, nil
}

// AppGate is the gate over the app's admin key, narrowed to the helper's `follow`, `seal-pub` and `sign-recovery-publish`.
// The gate is not handed out, because its published baseline would let any other signing through.
type AppGate struct {
	g     *gate.Gate
	label string
	s     State
}

func (a AppGate) Held() (signer.Held, error) { return a.g.Held() }

func (a AppGate) FollowFrom(c signer.Chain, held signer.Held) error { return a.g.FollowFrom(c, held) }

// SealKey is the helper's answer to `seal-pub`, and "" for a helper that answers `unknown command`. A head that holds the
// read key under another device refuses the answer, because a renewal would write it over that device's read key.
func (a AppGate) SealKey(head policydoc.Doc) (string, error) {
	device := a.label
	if r, ok := ownReadKey(a.s, head); ok {
		device = r.Device
	}
	return askSealPub(a.g, a.label, device)
}

func (a AppGate) SignRecoveryPublish(policy, keyList []byte, sigs [][]byte) (gate.Signed, error) {
	return a.g.SignRecoveryPublish(policy, keyList, sigs)
}

// check has k sign a fresh key-check message and verifies the signature at once, under the public key that state.json
// holds for k. An sk key whose signature has no user-presence flag fails here, because [sshsig.Verify] refuses it.
func (a Admin) check(ctx context.Context, k Key) error {
	g, pub, err := a.open(ctx, k)
	if err != nil {
		return err
	}
	return keyChallenge(g, k.Label, pub)
}

func keyChallenge(g *gate.Gate, label string, pub ssh.PublicKey) error {
	// The random bytes keep 2 checks from being the same message to a signer that shows what it signs.
	msg := make([]byte, len(checkMessagePrefix)+32)
	copy(msg, checkMessagePrefix)
	if _, err := rand.Read(msg[len(checkMessagePrefix):]); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	if err := g.Register(keyCheckNamespace, msg); err != nil {
		return err
	}
	armored, err := sshsig.Sign(g, keyCheckNamespace, msg)
	if err != nil {
		return err
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{pub}, keyCheckNamespace, msg, armored); err != nil {
		return fmt.Errorf("the signature does not verify under the key recorded for %s: %w", label, err)
	}
	return nil
}

// keyLine is pk written as 1 public key line with no comment, the 1 spelling that [names.KeyLine] accepts.
func keyLine(pk ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) }
