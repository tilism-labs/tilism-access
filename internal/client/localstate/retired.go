package localstate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// RetiredLock is the 2 locks of a retired state directory, or of a directory that `tlmaccess state end-account` deletes: its owner
// lock and the lock of the login certificate in it, so while they are held nothing writes a state into it. It also holds the
// directory opened as a root ([RetiredLock.Root]), through which its holder reads and deletes it.
type RetiredLock struct {
	dir    string
	root   *os.Root
	owner  *OwnerLock
	ensure *EnsureLock
	cut    func(removeStep) error
}

// LockRetired takes the owner lock and then the certificate lock of the retired state directory dir, without a wait, so a held
// one is [ErrBusy]. Taking them makes dir when it is missing, so a caller that must not make dir checks that it exists first.
// It then opens dir with [OpenPrivateRoot], and a link, a dir that others can reach, or a root that does not hold the locked
// file is [ErrNotPrivateDir], with both locks ended.
func (m *ModeLock) LockRetired(dir string) (*RetiredLock, error) {
	owner, err := m.LockOwner(Paths{Owner: dir})
	if err != nil {
		return nil, err
	}
	ensure, err := TryEnsure(dir)
	if err != nil {
		return nil, errors.Join(err, owner.Release())
	}
	held, err := rootRetired(dir, owner, ensure)
	if err != nil {
		return nil, errors.Join(err, ensure.Release(), owner.Release())
	}
	return held, nil
}

// rootRetired opens dir with [OpenPrivateRoot] and holds the root to be the directory whose lock file owner holds. On an error
// both locks are still the caller's.
func rootRetired(dir string, owner *OwnerLock, ensure *EnsureLock) (*RetiredLock, error) {
	root, err := OpenPrivateRoot(dir)
	if err != nil {
		return nil, err
	}
	if err := owner.heldIn(root); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return &RetiredLock{dir: dir, root: root, owner: owner, ensure: ensure}, nil
}

// heldIn reports an error unless root holds the file that l locks as its [OwnerLockFile]. The locks are taken by path and
// root is opened after them, so this test stops another directory put at that path in between.
func (l *OwnerLock) heldIn(root *os.Root) error {
	held, err := l.f.Stat()
	if err != nil {
		return err
	}
	inRoot, err := root.Lstat(OwnerLockFile)
	if err != nil {
		return fmt.Errorf("%w: %s has no lock file of its own: %w", ErrNotPrivateDir, root.Name(), err)
	}
	if !os.SameFile(held, inRoot) {
		return fmt.Errorf("%w: %s was replaced while its locks were taken", ErrNotPrivateDir, root.Name())
	}
	return nil
}

// Root is the directory of l as [OpenPrivateRoot] opened it under l's locks. Its holder reads the directory only through it, so
// that what it judges and what [RetiredLock.Remove] deletes are the 1 directory, whatever is put at its path after the open.
func (l *RetiredLock) Root() *os.Root { return l.root }

// Release closes [RetiredLock.Root] and ends both locks, the certificate's first, and returns the errors of all 3. The lock files
// stay, unless [RetiredLock.Remove] removed them.
func (l *RetiredLock) Release() error {
	return errors.Join(l.root.Close(), l.ensure.Release(), l.owner.Release())
}

type removeStep int

const (
	removeRest removeStep = iota
	removeState
	removeLast
)

// Remove deletes everything in l's directory but [StateFile] and the lock files, then StateFile, and last the lock files and the
// directory, each step synced, so a crash leaves what a rerun finishes. Every name is removed through [RetiredLock.Root], so no
// link is followed. The path is first held to still be that root, so a link or another directory put in its place is
// [ErrNotPrivateDir] with nothing removed.
func (l *RetiredLock) Remove() error {
	judged, err := judgePrivateDir(l.dir)
	if err == nil {
		err = sameRoot(l.dir, judged, l.root)
	}
	if err != nil {
		return err
	}
	root := l.root
	steps := []func() error{
		func() error { return removeAllBut(root) },
		func() error { return removeSynced(root, StateFile) },
		func() error { return l.removeDir(root) },
	}
	for i, step := range steps {
		if l.cut != nil {
			if err := l.cut(removeStep(i)); err != nil {
				return err
			}
		}
		if err := step(); err != nil {
			return fmt.Errorf("localstate: remove %s: %w", l.dir, err)
		}
	}
	return nil
}

func removeAllBut(root *os.Root) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == StateFile || IsLockFile(e.Name()) {
			continue
		}
		if err := root.RemoveAll(e.Name()); err != nil {
			return err
		}
	}
	return syncRoot(root)
}

func removeSynced(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncRoot(root)
}

func (l *RetiredLock) removeDir(root *os.Root) error {
	for _, name := range []string{EnsureLockFile, OwnerLockFile} {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(l.dir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(l.dir))
}

func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// OpenPrivateRoot opens dir as a root that no name below it reaches out of through a link, once [OpenPrivateDir] has judged dir
// private. os.OpenRoot follows a link at dir itself, so a link put in its place between the 2 opens is [ErrNotPrivateDir].
func OpenPrivateRoot(dir string) (*os.Root, error) {
	judged, err := judgePrivateDir(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if err := sameRoot(dir, judged, root); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

func judgePrivateDir(dir string) (fs.FileInfo, error) {
	d, err := OpenPrivateDir(dir)
	if err != nil {
		return nil, err
	}
	judged, err := d.Stat()
	return judged, errors.Join(err, d.Close())
}

// sameRoot refuses root, opened from the path dir, with [ErrNotPrivateDir] unless it is the directory whose Fstat is judged.
func sameRoot(dir string, judged fs.FileInfo, root *os.Root) error {
	opened, err := root.Stat(".")
	switch {
	case err != nil:
		return err
	case !os.SameFile(judged, opened):
		return fmt.Errorf("%s is no longer the directory that was opened, so it %w", dir, ErrNotPrivateDir)
	}
	return nil
}
