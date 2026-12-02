package runner

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

// Every method requires each path to be absolute and clean (ErrBadPath) and the directory it changes to pass rootowned
// (ErrUnsafeDir) before it creates or renames anything. rootowned judges the path the kernel walks, so an unclean
// "link/../x" would change a directory nobody checked.

// safeDir is nil when p is a clean path that root alone can replace: a directory to change, or a link's target.
func safeDir(p string) error {
	if why := rootowned.Unclean(p); why != "" {
		return fmt.Errorf("%w: %s", ErrBadPath, why)
	}
	if why := rootowned.Problem(p); why != "" {
		return fmt.Errorf("%w: %s", ErrUnsafeDir, why)
	}
	return nil
}

func safePath(path string) error {
	if why := rootowned.Unclean(path); why != "" {
		return fmt.Errorf("%w: %s", ErrBadPath, why)
	}
	return safeDir(filepath.Dir(path))
}

// WriteFile replaces path with data at exactly mode.Perm(), through a synced temporary file beside path, named so that
// sudo and sshd's includes ignore it, renamed over path. A failure leaves path as it was.
func (*Host) WriteFile(path string, data []byte, mode os.FileMode) error {
	if err := safePath(path); err != nil {
		return err
	}
	tmp, err := tempName(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	if err := writeNew(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return discard(tmp, err)
	}
	return syncDir(filepath.Dir(path))
}

// WriteTemp creates dir/<prefix><random> holding data at exactly mode.Perm(), synced, and returns its name. The
// caller renames or removes it.
func (*Host) WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (string, error) {
	if err := safeDir(dir); err != nil {
		return "", err
	}
	name, err := tempName(dir, prefix)
	if err != nil {
		return "", err
	}
	if err := writeNew(name, data, mode); err != nil {
		return "", err
	}
	if err := syncDir(dir); err != nil {
		return "", discard(name, err)
	}
	return name, nil
}

// Rename moves oldpath to newpath and syncs the directory it lands in, and the one it left if that differs.
func (*Host) Rename(oldpath, newpath string) error {
	if err := errors.Join(safePath(newpath), safePath(oldpath)); err != nil {
		return err
	}
	dir, from := filepath.Dir(newpath), filepath.Dir(oldpath)
	if err := os.Rename(oldpath, newpath); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil || from == dir {
		return err
	}
	return syncDir(from)
}

// Remove deletes the file or link at path and syncs its directory. It refuses a directory, and its error is an
// *os.PathError, so callers test os.IsNotExist.
func (*Host) Remove(path string) error {
	if err := safePath(path); err != nil {
		return err
	}
	if err := syscall.Unlink(path); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return syncDir(filepath.Dir(path))
}

// Symlink makes link point at target, refusing to replace anything, and syncs the directory. The target must be a
// clean absolute path that root alone can replace, because sshd and sudo read through the link as root.
func (*Host) Symlink(target, link string) error {
	if err := safePath(link); err != nil {
		return err
	}
	if err := safeDir(target); err != nil {
		return fmt.Errorf("link target: %w", err)
	}
	if err := os.Symlink(target, link); err != nil {
		return err
	}
	return syncDir(filepath.Dir(link))
}

// tempName is a name nothing else uses: 64 random bits after the prefix. A prefix with a separator would put the file
// in a directory nobody checked.
func tempName(dir, prefix string) (string, error) {
	if strings.Contains(prefix, "/") {
		return "", fmt.Errorf("%w: temporary file prefix %q holds a separator", ErrBadPath, prefix)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("runner: temporary name: %w", err)
	}
	return filepath.Join(dir, prefix+hex.EncodeToString(b[:])), nil
}

// writeNew creates path, which must not exist (a link there is refused, not followed), and fills it. The file is created 0600 and given its mode only after the write, so the data
// is never readable by more than its mode allows.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := createNew(path)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		if err = f.Chmod(mode.Perm()); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return discard(path, err)
	}
	return nil
}

// createNew creates path at 0600 for writing, by the rules of [writeNew], and refuses whatever is already there.
func createNew(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // G304: callers give fixed paths
}

// CreateFile creates path as a new file at exactly mode.Perm(), in a directory that only root can replace, and returns it
// open for writing. It refuses whatever is already at path, a link included, and the caller closes the file.
func (*Host) CreateFile(path string, mode os.FileMode) (*os.File, error) {
	if err := safePath(path); err != nil {
		return nil, err
	}
	f, err := createNew(path)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(mode.Perm()); err != nil {
		return nil, discard(path, errors.Join(err, f.Close()))
	}
	return f, nil
}

// discard removes a temporary file after cause stopped its use, and returns cause, joined with the removal's own error
// when the file could not be removed.
func discard(path string, cause error) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return errors.Join(cause, err)
	}
	return cause
}

func syncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0) //nolint:gosec // G304: dir is the parent of a path the caller named
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
