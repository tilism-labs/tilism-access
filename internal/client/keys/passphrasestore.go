package keys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
)

func readKeyNotice(getenv func(string) string, goos string) string {
	typed := "You type it each time this computer starts"
	if readagent.EndsAtLogout(getenv, goos) {
		typed = "You type it once per login session"
	}
	return "This device has no keyring, so its read key is encrypted with a passphrase that you choose.\n" +
		typed + ", and Tilism Access keeps the key unlocked until " + unlockedUntil(getenv, goos) + ".\n" +
		"If you forget it, nobody can recover the key. " + machine.SetUpAgain("to make a new owner device") + ".\n"
}

var ErrHolderFailed = errors.New("the read key is unlocked but its holder did not start, so every command would ask again")

// The 2 ends of a holder, which [readagent.EndsAtLogout] decides between. They are the words of `tilism key unlock
// --json`.
const (
	endsAtLogout  = "logout"
	endsAtRestart = "restart"
)

// holderEnd is when the holder of the unlocked read key ends, [endsAtLogout] or [endsAtRestart]. It is the only answer to
// that question.
func holderEnd(getenv func(string) string, goos string) string {
	if readagent.EndsAtLogout(getenv, goos) {
		return endsAtLogout
	}
	return endsAtRestart
}

// unlockedUntil is [holderEnd] as the person reads it, the only wording of how long the key stays unlocked.
func unlockedUntil(getenv func(string) string, goos string) string {
	if holderEnd(getenv, goos) == endsAtLogout {
		return "you log out"
	}
	return "this computer restarts"
}

const (
	readKeyNewPrompt = "Passphrase for this device's read key: "
	// readKeyAgainPrompt names the read key because the confirmation is asked alone, in its own SSH_ASKPASS dialog, where
	// "Again: " would not say which passphrase it confirms.
	readKeyAgainPrompt = "Type the passphrase for this device's read key again: "
	readKeyOpenPrompt  = "Enter the passphrase of this device's read key: "

	agentKeyNewPrompt = "Passphrase for this agent's key: "
	// agentKeyAgainPrompt names the agent key for the same reason as [readKeyAgainPrompt]: SSH_ASKPASS shows 1 prompt at a
	// time.
	agentKeyAgainPrompt = "Type the passphrase for this agent's key again: "
	agentKeyOpenPrompt  = "Enter the passphrase of this agent's key: "
)

const agentKeyNotice = "This machine has no keyring, so this agent's key is encrypted with a passphrase.\n" +
	"Tilism Access asks for it each time it opens the key, on the terminal or through the SSH_ASKPASS program.\n" +
	"If it is lost, nobody can recover the key, and the agent must join again with a new token from your owner.\n"

// passphraseStore is the [secretstore.Store] of a device with no keyring: it seals a key under a passphrase that the person
// types ([secretstore.EncryptKey]). The read key's store also starts the holder of the unlocked key ([readagent]), so nothing
// asks again until the holder ends.
type passphraseStore struct {
	a     Admin
	dir   string
	agent bool
	// kept is the command's passphrase, from Seal or from Open while keepAsked is set, which every later Seal and Open uses
	// without asking. Whoever makes the store ends with [forgetKept], which clears it.
	kept []byte
	// keepAsked makes Open keep the passphrase that it asked for and that opened the key, as Seal keeps its own, so a later
	// seal can reuse it ([keepPassphrase]).
	keepAsked bool
}

func (*passphraseStore) Name() string { return passphraseStoreName }

// usesHolder is whether store is the passphrase store, the only store whose key a holder keeps unlocked.
func usesHolder(store secretstore.Store) bool {
	p, ok := store.(*passphraseStore)
	return ok && !p.agent
}

// Seal returns key encrypted under the kept passphrase, or under a new one that it asks for twice and keeps. The caller ends
// with [forgetKept].
func (p *passphraseStore) Seal(ctx context.Context, key []byte) ([]byte, error) {
	pass := p.kept
	if pass == nil {
		notice, prompt, again := readKeyNotice(p.a.Getenv, runtime.GOOS), readKeyNewPrompt, readKeyAgainPrompt
		if p.agent {
			notice, prompt, again = agentKeyNotice, agentKeyNewPrompt, agentKeyAgainPrompt
		}
		var err error
		if pass, err = p.a.askNewPassphrase(ctx, notice, prompt, again); err != nil {
			return nil, err
		}
	}
	sealed, err := secretstore.EncryptKey(key, pass)
	if err != nil {
		if p.kept == nil {
			clear(pass)
		}
		return nil, err
	}
	p.kept = pass
	return sealed, nil
}

// forgetKept zeroes the passphrase that store kept, when store is the passphrase store. A caller that sealed a key, or set
// keepAsked, calls it when it ends, so that no passphrase stays in the heap after the command.
func forgetKept(store secretstore.Store) {
	if p, ok := store.(*passphraseStore); ok {
		clear(p.kept)
		p.kept = nil
	}
}

// keepPassphrase has store, when it is the passphrase store, keep the passphrase that its first Seal or Open of the command
// takes, and returns [forgetKept] for the caller to defer. It seals the seal key under the read key's passphrase even when
// the read key is a file that an earlier run left.
func keepPassphrase(store secretstore.Store) func() {
	if p, ok := store.(*passphraseStore); ok {
		p.keepAsked = true
	}
	return func() { forgetKept(store) }
}

// Open decrypts sealed under the kept passphrase, or under 1 answer to a question, and starts the holder of the read key it
// got; a wrong passphrase is 1 error, with no second question and no holder. The holder's socket is made of the decrypted key,
// so a file that holds another key than state.json records never gets the recorded key's socket.
func (p *passphraseStore) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	pass, asked := p.kept, p.kept == nil
	if asked {
		prompt := readKeyOpenPrompt
		if p.agent {
			prompt = agentKeyOpenPrompt
		}
		var err error
		if pass, err = p.a.askPassphrase(ctx, prompt); err != nil {
			return nil, err
		}
	}
	key, err := secretstore.DecryptKey(sealed, pass)
	switch {
	case err != nil && asked:
		clear(pass)
		fallthrough
	case err != nil:
		return nil, fmt.Errorf("the passphrase is wrong, or the file is not a key that this version sealed: %w", err)
	case asked && p.keepAsked:
		p.kept = pass
	case asked:
		clear(pass)
	}
	s, err := ssh.ParsePrivateKey(key)
	if err != nil {
		clear(key)
		return nil, err
	}
	if p.agent || !names.ReadKeyFile.Allows(s.PublicKey()) {
		return key, nil
	}
	if err := p.a.ensureHolder(ctx, p.dir, key, s.PublicKey()); err != nil {
		clear(key)
		return nil, fmt.Errorf("%w: %w", ErrHolderFailed, err)
	}
	return key, nil
}

// ensureHolder starts a holder of pub for dir or, when [readagent.ErrAlreadyRunning] says one answers there, dials it and
// refuses a holder of another key with [readagent.ErrNotTheHolder]. It is the 1 place that starts a holder, so that no caller
// meets "already running".
func (a Admin) ensureHolder(ctx context.Context, dir string, key []byte, pub ssh.PublicKey) error {
	return joinRunning(a.startReadAgent(ctx, dir, key, pub), func() error {
		_, err := readagent.Dial(ctx, a.Getenv, dir, pub)
		return err
	})
}

// joinRunning forgives only [readagent.ErrAlreadyRunning] from a start, and only when holdsKey says that the running holder
// holds the key that was to be started, so that a holder of another key is never joined.
func joinRunning(started error, holdsKey func() error) error {
	if !errors.Is(started, readagent.ErrAlreadyRunning) {
		return started
	}
	if err := holdsKey(); err != nil {
		return fmt.Errorf("a holder was already running: %w", err)
	}
	return nil
}

func (a Admin) startReadAgent(ctx context.Context, dir string, key []byte, pub ssh.PublicKey) error {
	if a.StartReadAgent != nil {
		return a.StartReadAgent(ctx, a.Getenv, dir, pub, key)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("keys: the tilism program that starts the holder: %w", err)
	}
	return readagent.Start(ctx, exe, a.Getenv, dir, pub, key)
}
