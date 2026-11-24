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
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const recoverCommand = "tilism init --recover"

const recoveringLabel = "backup"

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

// RecoveryKey is the recovery key that file and file+".pub" hold, which a device with no state recovers an account from. A plain
// file is never accepted as an admin key, and the key signs a check that proves what the file opens to is the key that its
// public file and its header name.
func (a Admin) RecoveryKey(ctx context.Context, file string) (Key, error) {
	a.command = recoverCommand
	raw, err := readRegular(file, MaxKeyFile)
	if err != nil {
		return Key{}, fmt.Errorf("the key file %s: %w. Run %s again with the file of your recovery key", file, err, a.command)
	}
	defer clear(raw)
	pubRaw, pub, err := readPublicFile(file + ".pub")
	if err != nil {
		return Key{}, fmt.Errorf("%w. Run %s again with the file of your recovery key, which has its public file beside it", err, a.command)
	}
	kind, err := a.checkBackupFile(file, raw, pubRaw, pub)
	if err != nil {
		return Key{}, err
	}
	k, err := a.checked(ctx, recoveringLabel, signer.Config{Kind: kind, Path: file}, recoverykey.Types())
	if err != nil {
		return Key{}, err
	}
	if k.Pub != keyLine(pub) {
		return Key{}, fmt.Errorf("%s.pub holds another key than %s does. Run %s again with the public file that was made with the key", file, file, a.command)
	}
	return k, nil
}

// checkBackupFile holds raw and pubRaw, the bytes of the recovery key's file and its public file, to what a recovery key's file
// is, before anything asks for its passphrase, and returns the kind of the signer that opens it. It is the 1 rule of both reads
// of the files.
func (a Admin) checkBackupFile(file string, raw, pubRaw []byte, pub ssh.PublicKey) (string, error) {
	if strings.HasPrefix(pub.Type(), "sk-") {
		if err := requireEncryptedBytes(raw); err != nil {
			return "", fmt.Errorf("the key file %s is not encrypted: %w. A recovery key is kept under a passphrase, and a plain file is never taken as an admin key. Run %s again with the file of your recovery key", file, err, a.command)
		}
		return signer.KindSK, nil
	}
	if _, err := recoverykey.Check(raw, pubRaw); err != nil {
		return "", fmt.Errorf("the key file %s is not a recovery key file that tilism reads: %w. Run %s again with the file of your recovery key and its public file", file, err, a.command)
	}
	return signer.KindFile, nil
}

// readPublicFile reads path, a regular file that is no link, and returns its bytes and its 1 public key.
func readPublicFile(path string) ([]byte, ssh.PublicKey, error) {
	raw, err := readRegular(path, names.MaxKeyLine+2)
	if err != nil {
		return nil, nil, fmt.Errorf("the public key file %s: %w", path, err)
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
	if !names.ValidAccount(admin.Label) {
		return State{}, fmt.Errorf("the policy gives the key a name that no key may have, %s, so nothing was written", canon.Quote([]byte(admin.Label)))
	}
	if want := backupKindOf(k); admin.Kind != want {
		return State{}, fmt.Errorf("the policy lists %s as a key of kind %q, and a recovery key that is held like this one is kind %q, so a recovery can't use it as one. Run %s with the file of your recovery key",
			admin.Label, admin.Kind, want, a.command)
	}
	k.Label, k.Kind = admin.Label, admin.Kind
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
		Keys: []Key{k}, ReadKey: readKey, ReadKeyStore: store.Name(), ReadKeyStaged: true,
		Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin,
	}
	if s.SealKey, err = a.ensureSealKey(ctx, dir, os.Geteuid(), store, sealKeyTaken(s, &head)); err != nil {
		return State{}, err
	}
	return s, nil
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
	if priv, err = readRegular(file, MaxKeyFile); err != nil {
		return nil, nil, fmt.Errorf("the recovery key's file %s: %w", file, err)
	}
	pub, got, err := readPublicFile(file + ".pub")
	switch {
	case err != nil:
		clear(priv)
		return nil, nil, fmt.Errorf("%w. Run %s again with the file of your recovery key, which has its public file beside it", err, a.command)
	case keyLine(got) != k.Pub:
		clear(priv)
		return nil, nil, fmt.Errorf("%s.pub holds another key than the one that was checked, so it was changed after the check. Run %s again with the public file that was made with the key", file, a.command)
	}
	if _, err := a.checkBackupFile(file, priv, pub, got); err != nil {
		clear(priv)
		return nil, nil, fmt.Errorf("%s was changed after it was checked: %w", file, err)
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
