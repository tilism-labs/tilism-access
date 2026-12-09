package keys

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// recoveryLabels are the labels of the 2 recovery keys that `init owner` designates, because a tenant whose first document has
// none can never gain one. A fixed label lets a setup that stopped part way find the file that it made.
var recoveryLabels = [...]string{"recovery-1", "recovery-2"}

// The passphrase is the only thing that protects a recovery key file off this device, so the notice says where it and the
// files belong. A vault that a sign-in method opens would hand the passphrase to whoever took that method.
const recoveryNotice = "Now your 2 recovery keys: software keys in 2 files, which can take over if you lose your owner key, and each can replace the other.\n" +
	"The files are encrypted with this passphrase, shown once:\n\n  %s\n\n" +
	"Save it in a password manager that none of your account's sign-in methods, such as your Google, GitHub or Apple account, can open, and not with the files. Without it the keys can't be used, and with it anyone who holds a file can use it.\n" +
	"Keep the files themselves offline, in 2 different places.\n"

// missingRecoveryKeys are the labels of [recoveryLabels] that s holds no recovery key under, in order. A key of another kind
// under one of them never stands in for one.
func (s State) missingRecoveryKeys() []string {
	var out []string
	for _, label := range recoveryLabels {
		if k := s.find(label); k == nil || k.Kind != kindRecovery {
			out = append(out, label)
		}
	}
	return out
}

// recoveryKeys makes each recovery key that s lacks under 1 passphrase, shown once and confirmed saved before the first file
// is made, and the caller holds the owner lock. Each key's check asks for the passphrase back, so one saved wrong is found
// here. Each is saved before the next is made, so a stop between them resumes at the second.
func (a Admin) recoveryKeys(ctx context.Context, in *bufio.Reader, dir string, s State) error {
	pass := ""
	passphrase := func() (string, error) {
		if pass == "" {
			var err error
			pass, err = a.recoveryPassphrase(in)
			return pass, err
		}
		return pass, nil
	}
	for _, label := range s.missingRecoveryKeys() {
		cfg, err := a.keyHandle(ctx, dir, label, signer.KindFile, passphrase)
		if err != nil {
			return err
		}
		if _, err := a.checkRecoveryFile(cfg.Path); err != nil {
			return err
		}
		k, err := a.checked(ctx, label, cfg, names.OwnerKeyFile)
		if err != nil {
			return err
		}
		k.Kind = kindRecovery
		switch err := s.add(k); {
		case errors.Is(err, errKeyHeld):
			return fmt.Errorf("the recovery key %s is a copy of a key you already have, because every new key is a different key, and a policy holds each key once. Move %s away, and run %s again to make a new one",
				label, filepath.Join(dir, keysDir, label), a.command)
		case err != nil:
			return err
		}
		if err := Save(dir, s); err != nil {
			return err
		}
		a.say(a.Out, "Your recovery key %s works.\n", label)
	}
	return nil
}

// checkRecoveryFile holds the recovery key file at path and its public file to what `init --recover` accepts
// ([recoverykey.Check]) before the key is designated, and returns the key that both hold. Otherwise a file could sign the key
// list and then be refused on the day that it is needed.
func (a Admin) checkRecoveryFile(path string) (ssh.PublicKey, error) {
	raw, err := localstate.ReadRegularFile(path, MaxKeyFile)
	if err != nil {
		return nil, fmt.Errorf("the recovery key file: %w. Move it away, and run %s again to make a new one", err, a.command)
	}
	defer clear(raw)
	pubRaw, _, err := readPublicFile(path + ".pub")
	if err != nil {
		return nil, fmt.Errorf("%w. Move %s and its public file away, and run %s again to make a new one", err, path, a.command)
	}
	pub, err := recoverykey.Check(raw, pubRaw)
	if err != nil {
		return nil, fmt.Errorf("the recovery key file %s is not one that %s reads: %w. Move it and its public file away, and run %s again to make a new one",
			path, recoverCommand, err, a.command)
	}
	return pub, nil
}

// appRecoveryKeys are the recovery keys of the app's key step from the 2 --recovery-pub files, each signed by the key file
// beside it without ".pub" and held to [Admin.checkRecoveryFile] before anything is signed or saved. No key check signs
// here, because the passphrase is the app's to give.
func (a Admin) appRecoveryKeys(pubFiles [2]string) ([]Key, error) {
	out := make([]Key, len(pubFiles))
	for i, pubFile := range pubFiles {
		path, ok := strings.CutSuffix(pubFile, ".pub")
		if !ok {
			return nil, fmt.Errorf("--recovery-pub names the public file of a recovery key file, which is the key file's name with .pub added, and %s is not one", pubFile)
		}
		path, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		pub, err := a.checkRecoveryFile(path)
		if err != nil {
			return nil, err
		}
		out[i] = Key{Label: recoveryLabels[i], Pub: keyLine(pub), Storage: signer.StorageSoftware, Kind: kindRecovery,
			Signer: signer.Config{Kind: signer.KindFile, Path: path}}
	}
	return out, nil
}

// recoveryPassphrase returns the passphrase only once the owner has confirmed that it is saved, because a key made under a
// passphrase that nobody kept can never be used.
func (a Admin) recoveryPassphrase(in *bufio.Reader) (string, error) {
	if !a.StderrTerminal {
		return "", fmt.Errorf("the recovery passphrase is shown once on your screen, and stderr is not a terminal here, so a log or a file could keep it. Run %s with stderr on the terminal", a.command)
	}
	pass, err := newPassphrase()
	if err != nil {
		return "", err
	}
	a.say(a.Err, recoveryNotice, pass)
	if err := a.confirmSaved(in); err != nil {
		return "", err
	}
	return pass, nil
}

// confirmSaved gives up when the input ends before an Enter, because nobody then confirmed anything.
func (a Admin) confirmSaved(in *bufio.Reader) error {
	a.say(a.Err, "Press Enter once you have saved it: ")
	if _, err := in.ReadString('\n'); err != nil {
		return a.noAnswer(err)
	}
	return nil
}

// errAppKeysAreOne is the app answering the same key for 2 of its roles. A key has 1 role, and 2 recovery keys that are 1
// key can't replace each other.
var errAppKeysAreOne = errors.New("a key has 1 role, so nothing was saved. The app makes a key of its own for each")

// appKeyRoles are the roles of the Mac app's keys in the order that [distinctAppKeys] names them.
var appKeyRoles = append([]string{appAdminKeyRole, appReadKeyRole}, recoveryLabels[:]...)

// distinctAppKeys refuses pubs with [errAppKeysAreOne] when 2 of them are 1 key by [sshsig.SecretID]. It runs before any key
// signs, because [State.add] refuses a key held twice only after the admin key has signed, which costs the owner a Face ID
// for a setup that can't be saved.
func distinctAppKeys(roles []string, pubs []ssh.PublicKey) error {
	seen := map[string]string{}
	for i, pub := range pubs {
		id := sshsig.SecretID(pub)
		if other, ok := seen[id]; ok {
			return fmt.Errorf("the app answered the same key as its %s key and as its %s key, and %w", other, roles[i], errAppKeysAreOne)
		}
		seen[id] = roles[i]
	}
	return nil
}

func (s State) holdsAppRecoveryKeys(pubs []ssh.PublicKey) bool {
	for i, label := range recoveryLabels {
		if k := s.find(label); k == nil || k.Kind != kindRecovery || !sameKey(k.Pub, pubs[i]) {
			return false
		}
	}
	return true
}
