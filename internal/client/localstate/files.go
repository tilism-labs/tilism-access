package localstate

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Directories are created 0700 and files 0600.
const dirMode = 0o700

const tempMark = ".tmp-"

func tempPattern(base string) string { return "." + base + tempMark + "*" }

// IsTemp reports whether name is the name of a temporary file that [WriteFile] makes, which a crash before its rename
// leaves behind.
func IsTemp(name string) bool {
	return strings.HasPrefix(name, ".") && strings.Contains(name, tempMark)
}

// PendingPublishExists reports whether a signed policy waits in [PendingPublishFile] in the owner directory. A file that
// can't be told to exist or not is an error, so that no caller reads it as absent.
func PendingPublishExists(owner string) (bool, error) {
	_, err := os.Lstat(filepath.Join(owner, PendingPublishFile))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("localstate: %w", err)
}

// WriteFile replaces path with data so that a crash leaves either the old file or the new one, and a failure leaves
// path as it was. The file is 0600 ([WriteFileMode] gives it another mode).
func WriteFile(path string, data []byte) error { return WriteFileMode(path, data, 0o600) }

// WriteFileMode is [WriteFile] with the file given mode, for a file that the user owns and that has a mode of its own,
// such as ~/.ssh/config.
func WriteFileMode(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("localstate: %w", err)
	}
	tmp, err := os.CreateTemp(dir, tempPattern(filepath.Base(path)))
	if err != nil {
		return fmt.Errorf("localstate: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if err = tmp.Chmod(mode); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("localstate: write %s: %w", path, err)
	}
	return syncDir(dir)
}

// TempName is a temporary name for the file called base, which [IsTemp] knows. It is for [CreateNew] when 2 writers may race
// for 1 file, where a fixed name would let each remove or take the other's temporary file.
func TempName(base string) string { return "." + base + tempMark + rand.Text() }

// CreateNew writes data to a new file at path through tmp, opened 0600 with O_EXCL and O_NOFOLLOW, and links tmp at path only
// after a sync. An existing path or tmp is an error that [errors.Is] matches with [fs.ErrExist], so 2 writers never both
// succeed. A failed directory sync after the link still leaves the whole file at path.
func CreateNew(path, tmp string, data []byte) error {
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // G304: beside the file that the caller names
	if err != nil {
		return fmt.Errorf("localstate: %w", err)
	}
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(tmp, path)
	}
	if err != nil {
		return fmt.Errorf("localstate: write %s: %w", path, err)
	}
	return syncDir(filepath.Dir(path))
}

var ErrTooLarge = errors.New("the file is over its cap")

// ReadFile reads the whole of path, reading no more than limit+1 bytes, and refuses a file over limit with [ErrTooLarge]. A
// missing file is an error that [errors.Is] matches with [fs.ErrNotExist].
func ReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names a file of its own state directory
	if err != nil {
		return nil, err
	}
	return readLimited(f, path, limit)
}

var ErrNotRegular = errors.New("the file is a link or not a regular file")

// ReadRegularFile is [ReadFile] for a regular file that no link was followed to, opened with O_NOFOLLOW so a swapped-in link is
// never read through and O_NONBLOCK so a planted pipe is refused, not waited on. It refuses a link or a file that is not a
// regular file with [ErrNotRegular].
func ReadRegularFile(path string, limit int64) ([]byte, error) {
	f, err := openNoFollow(path)
	if errors.Is(err, errLink) {
		return nil, fmt.Errorf("localstate: %s: %w", path, ErrNotRegular)
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("localstate: %s: %w", path, ErrNotRegular)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return readLimited(f, path, limit)
}

// OpenRegularIn opens name below root for reading and refuses a file that is not a regular file with [ErrNotRegular]. root
// follows a link only while it stays below root, O_NONBLOCK keeps a planted pipe from being waited on, and the caller closes
// the file.
func OpenRegularIn(root *os.Root, name string) (*os.File, error) {
	path := filepath.Join(root.Name(), name)
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("localstate: %w", err)
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("localstate: %s: %w", path, ErrNotRegular)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// ReadRegularFileIn is [ReadRegularFile] of name below root. A missing file is an error that [errors.Is] matches with
// [fs.ErrNotExist].
func ReadRegularFileIn(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := OpenRegularIn(root, name)
	if err != nil {
		return nil, err
	}
	return readLimited(f, filepath.Join(root.Name(), name), limit)
}

var errLink = errors.New("the file is a link")

// openNoFollow opens path for reading, refusing a link with [errLink], with O_NONBLOCK so that a planted pipe can't hang the
// open. Its callers judge the open file.
func openNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) //nolint:gosec // G304: the caller names the path
	// O_NOFOLLOW on a link fails with ELOOP, or with EMLINK on FreeBSD.
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
		return nil, errLink
	}
	return f, err
}

func readLimited(f *os.File, path string, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("localstate: read %s: %w", path, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("localstate: %s is over %d bytes: %w", path, limit, ErrTooLarge)
	}
	return raw, nil
}

// syncDir flushes the entries of dir, which is what makes a rename survive a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the parent of a path the caller named
	if err != nil {
		return fmt.Errorf("localstate: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("localstate: sync %s: %w", dir, err)
	}
	return nil
}

// OwnerStatePresent reports whether dir/state.json exists. It returns an error when it can't tell, such as a state
// directory it may not search.
func OwnerStatePresent(dir string) (bool, error) {
	fi, err := os.Stat(filepath.Join(dir, StateFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("localstate: %w", err)
	}
	return fi.Mode().IsRegular(), nil
}
