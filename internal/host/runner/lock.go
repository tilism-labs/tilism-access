package runner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/flock"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

var ErrLocked = errors.New("runner: the lock is held by another process")

// TryLock takes an exclusive flock on the file at path, creating it for root alone, and returns at once with ErrLocked
// when another process holds it. The file must be a regular file that only root can replace, since a lock that someone
// could swap excludes nothing.
func (*Host) TryLock(path string) (unlock func() error, err error) {
	if err := safePath(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) //nolint:gosec // G304: the caller gives a fixed name, and safePath has judged its directory
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || rootowned.Replaceable(fi)) {
		err = fmt.Errorf("runner: lock file %q is not a regular file that only root can replace", path)
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = ErrLocked
		}
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return func() error { return flock.Release(f) }, nil
}

// Mkdir makes the directory path with mode.Perm() (less the umask) and syncs the directory it is in. An existing entry
// is an error that wraps fs.ErrExist.
func (*Host) Mkdir(path string, mode os.FileMode) error {
	if err := safePath(path); err != nil {
		return err
	}
	if err := os.Mkdir(path, mode.Perm()); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
