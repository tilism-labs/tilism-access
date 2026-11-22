package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const recoverCommand = "tilism init --recover"

var errNotRegular = errors.New("it is not a regular file")

// readRegular reads the regular file at path, of at most limit bytes, and refuses a link or any other kind of file with
// [errNotRegular] and a larger one with [localstate.ErrTooLarge]. The file is opened without following a link and judged on
// the open handle, so that no swap can come between the judgement and the read.
func readRegular(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the file the person named, and the file in the owner state directory that a copy of it is kept as
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("keys: %w", err)
	case int64(len(raw)) > limit:
		return nil, localstate.ErrTooLarge
	}
	return raw, nil
}

// RecoveryKey is the backup key that file and file+".pub" hold, which a device with no state recovers an account from. A
// plain file is never accepted as an admin key, and the key signs a check that proves the file is the key that its public
// file says.
func (a Admin) RecoveryKey(ctx context.Context, file string) (Key, error) {
	a.command = recoverCommand
	if _, err := readRegular(file, MaxKeyFile); err != nil {
		return Key{}, fmt.Errorf("the key file %s: %w. Run %s again with the file of your backup key", file, err, a.command)
	}
	pub, err := readPublicFile(file + ".pub")
	if err != nil {
		return Key{}, fmt.Errorf("%w. Run %s again with the file of your backup key, which has its public half beside it", err, a.command)
	}
	switch err := requireEncrypted(file); {
	case errors.Is(err, errNotEncrypted):
		return Key{}, fmt.Errorf("the key file %s is not encrypted: %w. A backup key is kept under a passphrase, and a plain file is never taken as an admin key. Run %s again with the file of your backup key", file, err, a.command)
	case err != nil:
		return Key{}, fmt.Errorf("the key file %s can't be read: %w. Run %s again", file, err, a.command)
	}
	kind := signer.KindFile
	if strings.HasPrefix(pub.Type(), "sk-") {
		kind = signer.KindSK
	}
	k, err := a.checked(ctx, backupLabel, signer.Config{Kind: kind, Path: file})
	if err != nil {
		return Key{}, err
	}
	if k.Pub != keyLine(pub) {
		return Key{}, fmt.Errorf("%s.pub holds another key than %s does. Run %s again with the public file that was made with the key", file, file, a.command)
	}
	return k, nil
}

func readPublicFile(path string) (ssh.PublicKey, error) {
	if _, err := readRegular(path, names.MaxKeyLine+2); err != nil {
		return nil, fmt.Errorf("the public key file %s: %w", path, err)
	}
	return readKeyLine(path)
}

// RecoveredState places the backup key k in dir under the label that the policy gives it and returns the state of the
// recovered device, for the caller to complete and save. A kind other than `sk` or `recovery` is refused before a file is
// written, and a pair already there is kept only when its bytes match, so a run that a crash cut short runs again. The caller
// holds the owner lock.
func (a Admin) RecoveredState(ctx context.Context, dir string, k Key, admin policydoc.AdminKey, acct Account) (State, error) {
	a.command = recoverCommand
	if !names.ValidAccount(admin.Label) {
		return State{}, fmt.Errorf("the policy gives the key a name that no key may have, %s, so nothing was written", canon.Quote([]byte(admin.Label)))
	}
	if want := backupKindOf(k); admin.Kind != want {
		return State{}, fmt.Errorf("the policy lists %s as a key of kind %q, and a backup key that is held like this one is kind %q, so a recovery can't use it as one. Run %s with the file of your backup key",
			admin.Label, admin.Kind, want, a.command)
	}
	k.Label, k.Kind = admin.Label, admin.Kind
	priv, pub, err := recoveryFiles(k)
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
	defer forgetKept(store) // a failure between the seal and the open-back never reaches the store's Open
	readKey, err := ensureReadKey(ctx, dir, os.Geteuid(), store)
	if err != nil {
		return State{}, err
	}
	return State{
		Keys: []Key{k}, ReadKey: readKey, ReadKeyStore: store.Name(), ReadKeyStaged: true,
		Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin,
	}, nil
}

// backupKindOf is the policydoc kind of a recovery key held as k is: `sk` for a security key's handle and `recovery` for a
// key file.
func backupKindOf(k Key) string {
	if k.Signer.Kind == signer.KindSK {
		return signer.StorageSK
	}
	return kindRecovery
}

// recoveryFiles reads the backup key's file and its public file again for the copy and holds the bytes to what
// [Admin.RecoveryKey] checked, so a file swapped since the check is refused and never copied. The caller clears priv.
func recoveryFiles(k Key) (priv, pub []byte, err error) {
	file := k.Signer.Path
	if priv, err = readRegular(file, MaxKeyFile); err != nil {
		return nil, nil, fmt.Errorf("the backup key's file %s: %w", file, err)
	}
	if err := requireEncryptedBytes(priv); err != nil {
		clear(priv)
		return nil, nil, fmt.Errorf("the key file %s is not encrypted any more, so it was changed after it was checked: %w. Run %s again with the file of your backup key", file, err, recoverCommand)
	}
	if pub, err = readRegular(file+".pub", names.MaxKeyLine+2); err != nil {
		clear(priv)
		return nil, nil, fmt.Errorf("the backup key's file %s.pub: %w", file, err)
	}
	if got, err := parseKeyLine(pub, file+".pub"); err != nil || keyLine(got) != k.Pub {
		clear(priv)
		return nil, nil, fmt.Errorf("%s.pub holds another key than the one that was checked, so it was changed after the check. Run %s again with the public file that was made with the key", file, recoverCommand)
	}
	return priv, pub, nil
}

// keepCopy makes dst hold raw, which is at most limit bytes, and leaves a dst that already holds raw. Any other dst is
// refused and never replaced, because it is a key that this device holds.
func keepCopy(dst string, raw []byte, limit int64) error {
	have, err := readRegular(dst, limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return localstate.WriteFile(dst, raw)
	case err != nil:
		return fmt.Errorf("%s is there and can't be used: %w. Move it away and run %s again", dst, err, recoverCommand)
	case !bytes.Equal(have, raw):
		clear(have)
		return fmt.Errorf("%s is there, and it is not the key of the file that you gave. Move it away, or use another state directory (tilism --state DIR), and run %s again", dst, recoverCommand)
	}
	clear(have)
	return nil
}

var errSetupCutShort = errors.New("this device began setting up this account with tilism init owner and did not publish its first policy. Run tilism init owner to finish it, or use another state directory (tilism --state DIR) to recover the account there")

// CheckRecoverable reports whether this state is what a recovery of acct from backup would make (done), so that a run cut
// short is finished, and is nil for a directory with no state. An owner setup cut short before its first publish is
// [errSetupCutShort], and any other state is [errAccountSet]: a recovery never changes an account that this device has.
func (s State) CheckRecoverable(acct Account, backup ssh.PublicKey) (done bool, err error) {
	if s.Tenant == "" && len(s.Keys) == 0 && s.ReadKey == "" {
		return false, nil
	}
	id := sshsig.SecretID(backup)
	if (Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin}) != acct || !slices.ContainsFunc(s.Keys, func(k Key) bool { return secretID(k.Pub) == id }) {
		return false, errAccountSet
	}
	if s.Head == nil {
		return false, errSetupCutShort
	}
	return true, nil
}
