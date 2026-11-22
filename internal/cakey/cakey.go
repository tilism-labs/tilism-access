// Package cakey holds the routine CA's keys at rest, 1 constructor per way of keeping one, each returning an [ssh.Signer]. A key file is read only
// if it is a regular file, opened without following a link, owned by the CA user with no access for the group or others, in a directory no one else
// can write; creation never replaces a file.
package cakey

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// ErrKeyFile is a key file that the CA may not use: a link, not a regular file, open to the group or others, owned by
// another user, or in a directory that others can change.
var ErrKeyFile = errors.New("cakey: the key file is not one the CA may use")

// ReadPrivateFile returns the private file at path once it has passed [keys.KeyFileFault] as the user uid's and its directory has passed
// [dirFault]. It judges the file by fstat on the open file, so no rename can come between the judgement and the read. A missing file is
// [fs.ErrNotExist], not an [ErrKeyFile], so a caller can tell "make one" from "refuse".
func ReadPrivateFile(path string, uid int) ([]byte, error) { return readPrivateFile(path, uid, true) }

// ReadPrivateFileKeepTemp is [ReadPrivateFile] for a file that is not a key, such as the CA's config, and removes no
// leftover temporary file. A read that deletes a file beside the one it reads would surprise whoever staged it.
func ReadPrivateFileKeepTemp(path string, uid int) ([]byte, error) {
	return readPrivateFile(path, uid, false)
}

// readPrivateFile is the read of [ReadPrivateFile]; when sweep is set it removes the key's leftover temporary file.
func readPrivateFile(path string, uid int, sweep bool) ([]byte, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	d, err := OpenDir(dir, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	if sweep {
		if err := unix.Unlinkat(int(d.Fd()), keys.TempKeyName(base), 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: the leftover %s in %s can't be removed: %w", ErrKeyFile, keys.TempKeyName(base), dir, err)
		}
	}
	fd, err := unix.Openat(int(d.Fd()), base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("cakey: %w", &os.PathError{Op: "open", Path: path, Err: err})
	case err != nil:
		return nil, fmt.Errorf("%w: %s can't be opened, and a link there is refused: %w", ErrKeyFile, path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cakey: %w", err)
	}
	if why := keys.KeyFileFault(fi, uid); why != "" {
		return nil, fmt.Errorf("%w: %s %s", ErrKeyFile, path, why)
	}
	raw, err := keys.ReadKeyFile(f)
	if err != nil {
		return nil, fmt.Errorf("cakey: %s: %w", path, err)
	}
	return raw, nil
}

// OpenDir opens the directory dir of a private file, or the CA's state directory, without following a link, and returns it once [dirFault] accepts it.
// A directory that is not there is [fs.ErrNotExist].
func OpenDir(dir string, uid int) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("cakey: %w", &os.PathError{Op: "open", Path: dir, Err: err})
	case err != nil:
		return nil, fmt.Errorf("%w: the directory %s can't be opened, and a link there is refused: %w", ErrKeyFile, dir, err)
	}
	d := os.NewFile(uintptr(fd), dir)
	fi, err := d.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("cakey: %w", err), d.Close())
	}
	if why := dirFault(fi, uid); why != "" {
		return nil, errors.Join(fmt.Errorf("%w: the directory %s %s", ErrKeyFile, dir, why), d.Close())
	}
	return d, nil
}

// dirFault says why the opened directory of a key file cannot be trusted by the user uid ("" if it can): the group or
// others may change what is in it, or a user other than uid and root owns it.
func dirFault(fi os.FileInfo, uid int) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Sprintf("has mode %04o, which lets the group or others change what is in it", fi.Mode().Perm())
	case !ok:
		return "has no owner information" // what cannot be seen is not known safe
	case int(st.Uid) != uid && st.Uid != 0:
		return fmt.Sprintf("is owned by uid %d, not by you (%d) or root", st.Uid, uid)
	}
	return ""
}
