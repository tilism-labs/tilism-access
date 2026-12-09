package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// SealedReadKeyFile is the device's read key in the owner state directory, sealed by the store that state.json records
// ([State.ReadKeyStore]). It is the name that a second implementation of the local files reads.
const SealedReadKeyFile = "read-key.sealed"

// passphraseStoreName is what state.json and agent.json record for a key under a passphrase; it is not one of [secretstore]'s
// names, so only [Admin.sealingStore] answers it. It is a persisted value that must never change.
const passphraseStoreName = "passphrase"

const legacyReadKeyFile = "read-key"

// keygenArgv is the command line of ssh-keygen for a key of kind, signer.KindSK or signer.KindFile. An sk key is
// non-resident and gets no option that changes what a signature needs, such as no-touch-required, which would let a
// signature through without a touch.
func keygenArgv(kind, path, label string) []string {
	keyType := []string{"-t", "ecdsa-sk"}
	if kind == signer.KindFile {
		keyType = []string{"-t", "ecdsa", "-b", "384"}
	}
	return append(keyType, "-a", "100", "-C", label, "-f", path)
}

// runKeygen is what [Admin.Keygen] means when it is nil. Its environment is [signer.OpenSSHEnv], with no SSH_SK_PROVIDER
// or SSH_SK_HELPER, because a key made through a provider or helper that only this shell names would be recorded as a
// hardware key without being one.
func (a Admin) runKeygen(ctx context.Context, kind, path, label, passphrase string) error {
	cmd := exec.CommandContext(ctx, "ssh-keygen", keygenArgv(kind, path, label)...) //nolint:gosec // G204: a fixed program, and arguments built from a validated label and our own path
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.In, a.Err, a.Err
	askpass := []string{"SSH_ASKPASS_REQUIRE=never"}
	if passphrase != "" {
		var done func()
		var err error
		if askpass, done, err = withPassphrase(cmd, filepath.Dir(path), passphrase); err != nil {
			return err
		}
		defer done()
	}
	cmd.Env = signer.OpenSSHEnv(os.Environ(), askpass...)
	if err := cmd.Run(); err != nil {
		if kind == signer.KindSK {
			return fmt.Errorf("ssh-keygen could not make the key. It needs an OpenSSH with FIDO support and a security key: %w", err)
		}
		return fmt.Errorf("ssh-keygen could not make the key: %w", err)
	}
	return nil
}

// makeHandle has Keygen make a key of kind in a new private directory and then links its files into place. A link fails
// when its name is taken, so a handle that is already there is never replaced. The handle is linked last, so that its
// presence means the public half is there too.
func (a Admin) makeHandle(ctx context.Context, dir, label, kind, passphrase string) error {
	handles := filepath.Join(dir, keysDir)
	if err := os.MkdirAll(handles, 0o700); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	work, err := os.MkdirTemp(handles, ".new-")
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	made := filepath.Join(work, "key")
	keygen := a.Keygen
	if keygen == nil {
		keygen = a.runKeygen
	}
	if err := keygen(ctx, kind, made, label, passphrase); err != nil {
		return err
	}
	if mustBeEncrypted(kind, passphrase != "") {
		if err := requireEncrypted(made); err != nil {
			return fmt.Errorf("ssh-keygen did not put a passphrase on the key, so it was not kept. Make the key again: %w", err)
		}
	}
	var placed []string
	for _, ext := range []string{".pub", ""} {
		final := filepath.Join(handles, label+ext)
		if err := os.Link(made+ext, final); err != nil {
			for _, p := range placed {
				_ = os.Remove(p) //nolint:gosec // G703: a name this call just made from a label that names.ValidAccount held, so that no new public half sits beside an old handle
			}
			return fmt.Errorf("keys: the key was made but %s can't be saved: %w", label+ext, err)
		}
		placed = append(placed, final)
	}
	return nil
}

// ensureReadKey returns the public key line of the device's read key, of [names.ReadKeyFile], making the sealed key file when there is none. A
// file that exists is kept only when it is what this function would have made, because a read key signs without a touch.
func ensureReadKey(ctx context.Context, dir string, euid int, store secretstore.Store) (string, error) {
	s, err := readKeySigner(ctx, dir, euid, store, true)
	if err != nil {
		return "", err
	}
	return keyLine(s.PublicKey()), nil
}

type sealedKind struct {
	name   string
	advice string
	// parse is the signer of an opened key, and refuses a key of another type than the kind's. It does not clear the key.
	parse func(raw []byte) (ssh.Signer, error)
	// draw makes the key of a new file, as an unencrypted OpenSSH private key in PEM form, which the caller clears, and its
	// public half.
	draw func() ([]byte, ssh.PublicKey, error)
}

func readKeyKind() sealedKind {
	return sealedKind{"read key", plainReadKeyAdvice(), parseKeyOf(names.ReadKeyFile), newP384Key}
}

func loginKeyKind() sealedKind {
	return sealedKind{"login key", plainLoginKeyAdvice, parseKeyOf(names.LoginKey), newEd25519Key}
}

func agentKeyKind() sealedKind {
	return sealedKind{"agent key", plainAgentKeyAdvice, parseKeyOf(names.AgentKey), newEd25519Key}
}

const plainAgentKeyAdvice = "This version refuses an agent key in a plain file, because no key may sit in a plain file, and it never deletes yours. Move it away, and Tilism Access makes its own agent key."

// readKeySigner is the signer of the sealed read key file, which is made only when create is set. It never leaves this
// package, so that the one thing that signs with it is [ReadKey], behind its namespace limit.
func readKeySigner(ctx context.Context, dir string, euid int, store secretstore.Store, create bool) (ssh.Signer, error) {
	if err := refuseLegacyKey(dir, legacyReadKeyFile, readKeyKind()); err != nil {
		return nil, err
	}
	return sealedKeySigner(ctx, filepath.Join(dir, SealedReadKeyFile), readKeyKind(), euid, store, create)
}

func sealedKeySigner(ctx context.Context, path string, kind sealedKind, euid int, store secretstore.Store, create bool) (ssh.Signer, error) {
	raw, s, err := sealedKey(ctx, path, kind, euid, store, create)
	clear(raw)
	return s, err
}

// sealedKey opens the sealed key file of kind at path through store, and makes it when create is set and the file is missing.
// It returns the private key, which the caller clears, and its signer.
func sealedKey(ctx context.Context, path string, kind sealedKind, euid int, store secretstore.Store, create bool) ([]byte, ssh.Signer, error) {
	f, err := openSealedFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && create:
		return newSealedKey(ctx, path, kind, euid, store)
	case err != nil:
		return nil, nil, fmt.Errorf("keys: the %s %s can't be opened, and a link there is refused: %w", kind.name, path, err)
	}
	return unsealedKey(ctx, f, path, kind, euid, store)
}

// openSealedFile opens the sealed key file at path to read it. O_NONBLOCK keeps a FIFO planted at path from hanging the open,
// so that [KeyFileFault] can refuse it, and O_NOFOLLOW refuses a link.
func openSealedFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed name in the owner state directory
}

// unsealedKey returns the private key that store opens from f, and its signer, and closes f. The caller clears the key.
func unsealedKey(ctx context.Context, f *os.File, path string, kind sealedKind, euid int, store secretstore.Store) ([]byte, ssh.Signer, error) {
	defer func() { _ = f.Close() }()
	raw, err := unsealKey(ctx, f, path, kind, euid, store)
	if err != nil {
		return nil, nil, err
	}
	s, err := kind.parse(raw)
	if err != nil {
		clear(raw)
		return nil, nil, fmt.Errorf("keys: the %s %s: %w", kind.name, path, err)
	}
	return raw, s, nil
}

// parseKeyOf is the parse of a sealed kind whose key is of role: the signer of raw, a private key that needs no passphrase,
// refusing a key of another type. It does not clear raw, which the caller does.
func parseKeyOf(role names.KeyRole) func(raw []byte) (ssh.Signer, error) {
	return func(raw []byte) (ssh.Signer, error) {
		s, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, err
		}
		if !role.Allows(s.PublicKey()) {
			return nil, fmt.Errorf("it is a %s key, not %s", s.PublicKey().Type(), role.Wanted())
		}
		return s, nil
	}
}

// unsealKey returns the key that store opens from f after [KeyFileFault] has judged the file and [refusePlainKey] has
// judged what it holds. The caller clears what it returns.
func unsealKey(ctx context.Context, f *os.File, path string, kind sealedKind, euid int, store secretstore.Store) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if why := KeyFileFault(fi, euid); why != "" {
		return nil, fmt.Errorf("keys: the %s %s %s. Move it away so that Tilism Access can make its own, or fix it, and run the command again", kind.name, path, why)
	}
	blob, err := ReadKeyFile(f)
	if err != nil {
		return nil, fmt.Errorf("keys: the %s %s: %w", kind.name, canon.Quote([]byte(path)), err)
	}
	defer clear(blob)
	if err := refusePlainKey(path, kind, blob); err != nil {
		return nil, err
	}
	raw, err := store.Open(ctx, blob)
	if err != nil {
		return nil, fmt.Errorf("keys: the %s %s can't be opened through %s. Unlock %s and run the command again: %w", kind.name, path, store.Name(), store.Name(), err)
	}
	return raw, nil
}

// refusePlainKey refuses blob, the content of the sealed key file at path, when it is a private key that needs no passphrase.
// A plain one was put there by something else, and no store may pass it on as sealed.
func refusePlainKey(path string, kind sealedKind, blob []byte) error {
	if _, err := ssh.ParseRawPrivateKey(blob); err == nil {
		return fmt.Errorf("keys: the %s %s is a plain key that no store sealed, so it is refused unread. %s", kind.name, path, kind.advice)
	}
	return nil
}

// refuseLegacyKey refuses any entry in dir at the name that a key of kind had in a plain file, legacy, or at that file's
// temporary name, and never reads it. An error other than its absence is a refusal too, because what can't be seen is not
// known safe.
func refuseLegacyKey(dir, legacy string, kind sealedKind) error {
	for _, name := range []string{legacy, TempKeyName(legacy)} {
		path := filepath.Join(dir, name)
		switch _, err := os.Lstat(path); {
		case err == nil:
			return fmt.Errorf("keys: %s is a %s in a plain file. %s", path, kind.name, kind.advice)
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("keys: can't tell whether %s is there: %w", path, err)
		}
	}
	return nil
}

// KeyFileFault says why the file fi cannot be the key of the user uid ("" if it can). fi is the Fstat of the open file, so
// that no rename can come between the judgement and the read.
func KeyFileFault(fi os.FileInfo, uid int) string { return localstate.PrivateFileFault(fi, uid) }

const MaxKeyFile = 16 << 10

// ReadKeyFile reads the whole of f, an open private key file that [KeyFileFault] has judged, and leaves f open. It reads no
// more than MaxKeyFile+1 bytes and refuses a larger file with [localstate.ErrTooLarge] and not a head of it, which a parser
// might take for a key.
func ReadKeyFile(f *os.File) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, MaxKeyFile+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("keys: read the key file: %w", err)
	case len(raw) > MaxKeyFile:
		clear(raw)
		return nil, fmt.Errorf("the file is over %d bytes: %w", MaxKeyFile, localstate.ErrTooLarge)
	}
	return raw, nil
}

// TempKeyName is the name of the temporary file that [WriteNewKeyFile] writes the key at the file named base to. The name is
// fixed, so that a second name that a crash left for the key can be found and removed.
func TempKeyName(base string) string { return "." + base + ".new" }

// WriteNewKeyFile writes raw, a private key, to a new file at path, which must not exist, and its directory must. The key is
// written to a private temporary file and linked into place, so a key is never replaced and a crash never leaves half a key at
// path. A temporary file that a crash left is removed first, so the fixed name is for 1 writer of the key at a time.
func WriteNewKeyFile(path string, raw []byte) error {
	tmpPath := filepath.Join(filepath.Dir(path), TempKeyName(filepath.Base(path)))
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keys: %w", err)
	}
	return localstate.CreateNew(path, tmpPath, raw)
}

// newEd25519Key makes an ed25519 key, and returns it as an unencrypted OpenSSH private key in PEM form, which the caller
// clears, and its public half.
func newEd25519Key() ([]byte, ssh.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	defer clear(priv)
	return privatePEM(priv, pub)
}

// newP384Key makes an ECDSA P-384 key, and returns it as [newEd25519Key] returns its key.
func newP384Key() ([]byte, ssh.PublicKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	return privatePEM(priv, &priv.PublicKey)
}

// privatePEM is priv as an unencrypted OpenSSH private key in PEM form, which the caller clears, and pub, its public half.
func privatePEM(priv, pub any) ([]byte, ssh.PublicKey, error) {
	want, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	raw := pem.EncodeToMemory(block)
	clear(block.Bytes)
	return raw, want, nil
}

// newSealedKey makes a key of kind, seals it under store into a new file at path, and returns what the file opens back to:
// the private key, which the caller clears, and its signer. A file that does not open back is removed, because it would stop
// the next run.
func newSealedKey(ctx context.Context, path string, kind sealedKind, euid int, store secretstore.Store) ([]byte, ssh.Signer, error) {
	raw, want, err := kind.draw()
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	if want == nil {
		return nil, nil, fmt.Errorf("keys: the new %s has no public half, so nothing was sealed", kind.name)
	}
	sealed, err := store.Seal(ctx, raw)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %s could not seal the %s: %w", store.Name(), kind.name, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	if err := WriteNewKeyFile(path, sealed); err != nil {
		return nil, nil, err
	}
	opened, s, err := openMadeKey(ctx, path, kind, euid, store, want)
	if err != nil {
		_ = os.Remove(path)
		return nil, nil, err
	}
	return opened, s, nil
}

func openMadeKey(ctx context.Context, path string, kind sealedKind, euid int, store secretstore.Store, want ssh.PublicKey) ([]byte, ssh.Signer, error) {
	f, err := openSealedFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the %s %s was made and can't be opened: %w", kind.name, path, err)
	}
	raw, s, err := unsealedKey(ctx, f, path, kind, euid, store)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
		clear(raw)
		return nil, nil, fmt.Errorf("keys: the %s that %s sealed opened back as another key", kind.name, store.Name())
	}
	return raw, s, nil
}
