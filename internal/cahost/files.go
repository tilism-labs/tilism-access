package cahost

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

type owner struct{ uid, gid int }

func installer() owner { return owner{os.Geteuid(), os.Getegid()} }

const maxText = 1 << 20

// openOwnedDir opens the directory at path without following a link, and refuses one that belongs to neither the wanted owner
// nor the installer. A path that is not there wraps [fs.ErrNotExist]; the caller closes the directory.
func openOwnedDir(path string, want owner) (*os.File, fs.FileInfo, error) {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0) //nolint:gosec // G304: a path of the layout
	if err != nil {
		return nil, nil, fmt.Errorf("cahost: %s is not a directory that can be opened without following a link: %w", path, err)
	}
	fi, err := d.Stat()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("cahost: %w", err), d.Close())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, nil, errors.Join(fmt.Errorf("cahost: %s has no owner information", path), d.Close())
	}
	if got := int(st.Uid); got != want.uid && got != installer().uid {
		return nil, nil, errors.Join(fmt.Errorf("cahost: the directory %s is owned by uid %d, who is neither the CA's user nor the one that runs the install", path, got), d.Close())
	}
	return d, fi, nil
}

// ensureDir makes the directory at path, whose parent must exist, with the given owner and permissions. A directory
// already there must be no link, belong to the wanted owner or the installer, and have no permission that perm lacks,
// because otherwise someone else could have put a file there that the CA would later trust.
func ensureDir(path string, perm fs.FileMode, want owner) error {
	if err := os.Mkdir(path, perm); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("cahost: %w", err)
	}
	d, fi, err := openOwnedDir(path, want)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if fi.Mode().Perm()&^perm != 0 {
		return fmt.Errorf("cahost: the directory %s has mode %04o, which gives more than the %04o that it is made with", path, fi.Mode().Perm(), perm)
	}
	if err := d.Chown(want.uid, want.gid); err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	if err := d.Chmod(perm); err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	return nil
}

// tempName is the name that [stageFile] writes path's new content to first. It is fixed, so that a crash leaves a file that
// the next run and [Uninstall] know to remove.
func tempName(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".new")
}

// stageFile writes at most limit bytes of from to the temporary name of path, as a synced private file of the given owner
// and mode. Nothing at path changes until [commitFile], and a failure removes what it wrote.
func stageFile(path string, perm fs.FileMode, own owner, from io.Reader, limit int64) (err error) {
	tmpPath := tempName(path)
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cahost: %w", err)
	}
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // G304: beside a path of the layout
	if err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmpPath))
		}
	}()
	n, err := io.Copy(tmp, io.LimitReader(from, limit+1))
	switch {
	case err == nil && n > limit:
		err = fmt.Errorf("over %d bytes", limit)
	case err == nil:
		err = tmp.Chown(own.uid, own.gid)
	}
	if err == nil {
		err = tmp.Chmod(perm)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("cahost: write %s: %w", tmpPath, err)
	}
	return nil
}

func commitFile(path string) error {
	if err := os.Rename(tempName(path), path); err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	return nil
}

func replaceFile(path string, perm fs.FileMode, own owner, from io.Reader, limit int64) error {
	if err := stageFile(path, perm, own, from, limit); err != nil {
		return err
	}
	if err := commitFile(path); err != nil {
		return errors.Join(err, os.Remove(tempName(path)))
	}
	return nil
}

// removeIfThere removes the file or empty directory at path, and counts one that is already gone as removed, so that a
// repeated [Uninstall] finishes what a failed one began.
func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cahost: %w", err)
	}
	return nil
}
