package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// OfAccount reports whether s is a state of the account acct, by the tenant, the URL and the pin that name it.
func (s State) OfAccount(acct Account) bool {
	return Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin} == acct
}

// HoldsDeviceKey reports whether doc holds an admin key that the device of s signs with, staged or marked for removal included,
// or its read key. The recovery keys that s records are not the device's, because a head of the account holds them whether the
// device was removed or not.
func (s State) HoldsDeviceKey(doc policydoc.Doc) bool {
	var held []string
	for _, k := range doc.AdminKeys.All() {
		held = append(held, k.Key)
	}
	for _, r := range doc.ReadKeys.All() {
		held = append(held, r.Key)
	}
	own := func(k Key) bool { return k.hasSigner() && containsKey(held, k.Pub) }
	return containsKey(held, s.ReadKey) || slices.ContainsFunc(s.Keys, own)
}

// RetireDevice ends the read key holder's socket and the store's items that s, the state renamed to dir, keeps outside dir,
// other than for the keys in keep. Every failure is returned, joined, after every other key was tried, because the caller has
// put the new state in place already.
func (a Admin) RetireDevice(ctx context.Context, dir string, s State, keep []ssh.PublicKey) error {
	if s.ReadKey == "" {
		return nil
	}
	kept := func(pub ssh.PublicKey) bool {
		id := sshsig.SecretID(pub)
		return slices.ContainsFunc(keep, func(k ssh.PublicKey) bool { return sshsig.SecretID(k) == id })
	}
	read, err := names.KeyLine(s.ReadKey)
	if err != nil {
		return fmt.Errorf("keys: the read key of the retired state: %w", err)
	}
	var errs []error
	if !kept(read) {
		errs = append(errs, a.retireReadHolder(dir, read))
	}
	return errors.Join(append(errs, a.forgetSealedKeys(ctx, dir, s, read, kept))...)
}

// retireReadHolder removes the read key holder's socket: one in $XDG_RUNTIME_DIR did not go with the rename of the state
// directory to dir, so its holder signs for the retired state until this removes it.
func (a Admin) retireReadHolder(dir string, read ssh.PublicKey) error {
	sock, err := readagent.SocketPath(a.Getenv, dir, read)
	if err == nil {
		err = readagent.Retire(sock)
	}
	if err != nil {
		return fmt.Errorf("keys: the holder of the retired read key: %w", err)
	}
	return nil
}

// forgetSealedKeys removes the store's items for the keys that s seals, read and the rest of [sealedKeysOf], other than the
// keys that kept holds.
func (a Admin) forgetSealedKeys(ctx context.Context, dir string, s State, read ssh.PublicKey, kept func(ssh.PublicKey) bool) error {
	store, err := a.readKeyStore(ctx, dir, s)
	switch {
	case errors.Is(err, errAppReadKeyOutsideCall), errors.Is(err, errReadKeyHeldByHelper):
		return nil
	case err != nil:
		return fmt.Errorf("keys: the store of the retired read key: %w", err)
	}
	forgetter, ok := store.(secretstore.Forgetter)
	if !ok {
		return nil
	}
	pubs, err := sealedKeysOf(dir, s, read)
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	for _, pub := range pubs {
		if kept(pub) {
			continue
		}
		if err := forgetter.Forget(ctx, pub); err != nil {
			errs = append(errs, fmt.Errorf("keys: %s: %w", forgetter.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// sealedKeysOf is the public halves of the keys that s seals in its read key's store: read, the seal key when this CLI made it,
// and the login key that [LoginPubFile] names. A key that does not parse is an error beside the keys that do, so that those are
// still forgotten.
func sealedKeysOf(dir string, s State, read ssh.PublicKey) ([]ssh.PublicKey, error) {
	pubs := []ssh.PublicKey{read}
	var errs []error
	if s.SealKey != "" && s.makesSealKey() {
		if pub, err := sealKeyPub(s.SealKey); err != nil {
			errs = append(errs, fmt.Errorf("keys: the seal key of the retired state: %w", err))
		} else {
			pubs = append(pubs, pub)
		}
	}
	switch pub, err := readLoginPub(filepath.Join(dir, LoginPubFile)); {
	case err == nil:
		pubs = append(pubs, pub)
	case !errors.Is(err, fs.ErrNotExist):
		errs = append(errs, fmt.Errorf("keys: the login key of the retired state: %w", err))
	}
	return pubs, errors.Join(errs...)
}

func sealKeyPub(sealKey string) (ssh.PublicKey, error) {
	point, err := names.SealKey(sealKey)
	if err != nil {
		return nil, err
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point.Bytes())
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(ec)
}
