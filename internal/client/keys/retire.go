package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// OfAccount reports whether s is a state of the account acct, by the tenant, the URL and the pin that name it.
func (s State) OfAccount(acct Account) bool { return s.Account() == acct }

func (s State) Account() Account { return Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin} }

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
	return a.retire(ctx, stateDir{path: dir}, s, keep)
}

// stateDir is a state directory read by its path alone, or, when root is set, only through root, so that nothing put at its
// path after `tilism state remove-retired` judged it is read and nothing that it names is ended.
type stateDir struct {
	path string
	root *os.Root
}

func (d stateDir) loginPub() (ssh.PublicKey, error) {
	if d.root == nil {
		return readLoginPub(filepath.Join(d.path, LoginPubFile))
	}
	return parseLoginPub(localstate.ReadRegularFileIn(d.root, LoginPubFile, loginPubCap))
}

// deletesSocket reports whether sock is below a directory read through its root, whose deletion removes sock through that
// root. Both paths are clean, so a prefix of the directory and a separator is below it.
func (d stateDir) deletesSocket(sock string) bool {
	return d.root != nil && strings.HasPrefix(sock, d.path+string(filepath.Separator))
}

func (a Admin) retire(ctx context.Context, d stateDir, s State, keep []ssh.PublicKey) error {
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
		errs = append(errs, a.retireReadHolder(d, read))
	}
	return errors.Join(append(errs, a.forgetSealedKeys(ctx, d, s, read, kept))...)
}

// RetireKeeping is [Admin.RetireDevice] of s, the state that [CheckRetiredRemovable] read through root, keeping the read, seal and
// login keys of live. A key of live that can't be read is an error before anything is ended, because the holder or the item of a
// key that live uses must not go with the retired state.
func (a Admin) RetireKeeping(ctx context.Context, root *os.Root, dir string, s State, owner string, live State) error {
	var keep []ssh.PublicKey
	if live.ReadKey != "" {
		read, err := names.KeyLine(live.ReadKey)
		if err != nil {
			return fmt.Errorf("keys: the read key of the state in %s: %w", owner, err)
		}
		if keep, err = sealedKeysOf(stateDir{path: owner}, live, read); err != nil {
			return err
		}
	}
	return a.retire(ctx, stateDir{path: dir, root: root}, s, keep)
}

// CheckRetiredRemovable reports nil when `tilism state remove-retired` may delete every file in dir, read only through root, and
// returns the state that it judged. dir is removable when it holds only lock files, or when its state is of acct and neither
// that state's device keys nor any key file in it holds a key of head. Other files with no state, or a state that can't be read,
// keep dir.
func CheckRetiredRemovable(root *os.Root, dir string, acct Account, head policydoc.Doc) (State, error) {
	return checkRemovable(root, dir, []Account{acct}, &head)
}

// CheckEndedRemovable is [CheckRetiredRemovable] for a directory beside the owner state directory when the owner has ended the
// accounts accts, with the owner's choice in place of the head's test. dir is removable when it holds no [localstate.StateFile]
// or a state of 1 of accts whatever keys it holds. A state of another account, or one that can't be read, keeps dir.
func CheckEndedRemovable(root *os.Root, dir string, accts []Account) (State, error) {
	return checkRemovable(root, dir, accts, nil)
}

// ErrKept marks each refusal of [CheckRetiredRemovable] and [CheckEndedRemovable] that judged that dir stays. Their other
// refusal is a dir that could not be read to the end, which a caller counts as a failure that a rerun takes up.
var ErrKept = errors.New("keys: the directory is kept")

type keptError struct{ error }

func (keptError) Is(target error) bool { return target == ErrKept }

func (e keptError) Unwrap() error { return e.error }

func kept(format string, args ...any) error { return keptError{fmt.Errorf(format, args...)} }

func checkRemovable(root *os.Root, dir string, accts []Account, head *policydoc.Doc) (State, error) {
	scan, err := scanRetired(root, dir, head)
	switch {
	case err != nil:
		return State{}, fmt.Errorf("keys: %s can't be read to the end, so Tilism Access can't tell that it holds no key that your account uses: %w", dir, err)
	case !scan.holdsFiles, !scan.holdsState && head == nil:
		return State{}, nil
	case !scan.holdsState:
		return State{}, kept("keys: %s holds files and no %s, so nothing says whose keys they are, and Tilism Access keeps it", dir, localstate.StateFile)
	}
	s, err := loadIn(root)
	switch {
	case err != nil:
		return State{}, kept("keys: the state in %s can't be read, so nothing says whose keys it holds, and Tilism Access keeps it: %w", dir, err)
	case !slices.ContainsFunc(accts, s.OfAccount):
		return State{}, kept("keys: %s holds the state of another account, and Tilism Access keeps it", dir)
	case head == nil:
		return s, nil
	case s.HoldsDeviceKey(*head):
		return State{}, kept("keys: Tilism Access keeps %s, because your account still uses a key of the device whose state it holds", dir)
	case len(scan.keeping) > 0:
		return State{}, kept("keys: Tilism Access keeps %s, because it holds a key that your account still uses, or a private key whose public key can't be read, in %s. Move those files out of it to remove it", dir, strings.Join(scan.keeping, ", "))
	}
	return s, nil
}

type retiredScan struct {
	holdsFiles bool
	holdsState bool
	keeping    []string
}

// scanRetired judges each regular file below root, at any depth and following no link, with [keepsRetired], not counting the
// lock files at the top of dir. A nil head judges no file, because the owner who ended the account chose to remove its keys.
func scanRetired(root *os.Root, dir string, head *policydoc.Doc) (retiredScan, error) {
	var scan retiredScan
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case name == ".":
			return nil
		}
		top := path.Dir(name) == "."
		regular := d.Type().IsRegular()
		if top && regular && localstate.IsLockFile(name) {
			return nil
		}
		scan.holdsFiles = true
		scan.holdsState = scan.holdsState || (top && regular && name == localstate.StateFile)
		if !regular || head == nil {
			return nil
		}
		keeps, err := keepsRetired(root, name, *head)
		if keeps {
			scan.keeping = append(scan.keeping, filepath.Join(dir, filepath.FromSlash(name)))
		}
		return err
	})
	return scan, err
}

// privateKeyArmour is the end of the first line of every PEM private key, OpenSSH's and the older forms alike.
var privateKeyArmour = []byte(" PRIVATE KEY-----")

// keepsRetired reports whether the regular file name keeps its retired state directory: it is a key file that holds a key of
// head, or a private key file whose public keys can't be read. Only its first [MaxKeyFile] bytes are read, so a file over the
// cap keeps the directory when those bytes hold a private key's armour.
func keepsRetired(root *os.Root, name string, head policydoc.Doc) (bool, error) {
	f, err := localstate.OpenRegularIn(root, name)
	if err != nil {
		return false, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxKeyFile+1))
	defer clear(raw)
	if err = errors.Join(err, f.Close()); err != nil {
		return false, err
	}
	whole := len(raw) <= MaxKeyFile
	armoured := bytes.Contains(raw[:min(len(raw), MaxKeyFile)], privateKeyArmour)
	switch {
	case armoured && !whole:
		return true, nil
	case armoured:
		pubs, err := recoverykey.PublicKeys(raw)
		return err != nil || slices.ContainsFunc(pubs, head.HoldsSecret), nil
	case !whole:
		return false, nil
	}
	pub, err := names.KeyLine(strings.TrimSpace(string(raw)))
	return err == nil && head.HoldsSecret(pub), nil
}

// retireReadHolder removes the read key holder's socket: one in $XDG_RUNTIME_DIR did not go with the rename of the state
// directory to d, so its holder signs for the retired state until this removes it. For a d read through its root, the socket is
// not removed by its path, which may name another directory by now ([stateDir.deletesSocket]).
func (a Admin) retireReadHolder(d stateDir, read ssh.PublicKey) error {
	sock, err := readagent.SocketPath(a.Getenv, d.path, read)
	if err == nil && !d.deletesSocket(sock) {
		err = readagent.Retire(sock)
	}
	if err != nil {
		return fmt.Errorf("keys: the holder of the retired read key: %w", err)
	}
	return nil
}

// forgetSealedKeys removes the store's items for the keys that s seals, read and the rest of [sealedKeysOf], other than the
// keys that kept holds.
func (a Admin) forgetSealedKeys(ctx context.Context, d stateDir, s State, read ssh.PublicKey, kept func(ssh.PublicKey) bool) error {
	store, err := a.readKeyStore(ctx, d.path, s)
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
	pubs, err := sealedKeysOf(d, s, read)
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
func sealedKeysOf(d stateDir, s State, read ssh.PublicKey) ([]ssh.PublicKey, error) {
	pubs := []ssh.PublicKey{read}
	var errs []error
	if s.SealKey != "" && s.makesSealKey() {
		if pub, err := sealKeyPub(s.SealKey); err != nil {
			errs = append(errs, fmt.Errorf("keys: the seal key of the retired state: %w", err))
		} else {
			pubs = append(pubs, pub)
		}
	}
	switch pub, err := d.loginPub(); {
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
