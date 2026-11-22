package approver

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// ErrUntrusted is a path that the approver will not believe: a link, the wrong kind of entry, another user's, or one the
// group or others can change or read as its kind forbids. Its text names the path and the fault and never what the path
// holds.
var ErrUntrusted = errors.New("approver: the path is not trusted")

// trust is what the approver asks of 1 path whose content decides what it signs, and every such path is opened by
// [openTrusted] or [openTrustedAt]. A path is judged by its last entry only, because its ancestors are assumed to be trusted.
type trust struct {
	name    string
	dir     bool
	rootOwn bool // root may own the path as well as the approver's user, as for a file that the owner's CI tool writes
	barred  fs.FileMode
	// judge, when set, is the whole of the judgement of the open file's Fstat, instead of rootOwn and barred. It is for a
	// kind of path whose rule another package owns.
	judge func(fi os.FileInfo, uid int) string
}

var (
	// keyTrust is the delegate key file, which only its owner may reach, by the rule that the owner's read key follows.
	keyTrust = trust{name: "key_file", judge: keys.KeyFileFault}
	// configTrust is the config file, which holds the rules, so only its owner (or root) may change it.
	configTrust = trust{name: "the config file", rootOwn: true, barred: 0o022}
	// stateTrust is the state directory, which only its owner may reach: it holds the journal, whose certificates sign in the
	// delegate's name.
	stateTrust     = trust{name: "state_dir", dir: true, judge: localstate.PrivateDirFault}
	tokenFileTrust = trust{name: "ci_tokens_file", rootOwn: true, barred: 0o022}
	// tokenDirTrust is the token file's directory. A spend renames a file into it, and whoever may write there may put another
	// user's file in the place of a trusted one.
	tokenDirTrust = trust{name: "the directory of ci_tokens_file", dir: true, rootOwn: true, barred: 0o022}
)

// openTrusted opens path for reading and holds the open file to t by its Fstat, so that no rename after the open can change
// what was judged. It refuses a link, does not wait for a pipe's writer, and returns [ErrUntrusted] for a fault of the path.
func openTrusted(path string, t trust) (*os.File, error) {
	return openTrustedAt(unix.AT_FDCWD, path, t, os.Getuid())
}

// openTrustedAt is [openTrusted] for the user uid and for name relative to the open directory dirFD, or to the working
// directory for [unix.AT_FDCWD]. A judged directory that stays open cannot be swapped by a rename, so what is opened in
// it is the entry it holds.
func openTrustedAt(dirFD int, name string, t trust, uid int) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if t.dir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(dirFD, name, flags, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return nil, fmt.Errorf("%w: %s %s is a symbolic link", ErrUntrusted, t.name, name)
		case t.dir && errors.Is(err, syscall.ENOTDIR): // Linux answers so for a link to a directory too
			return nil, fmt.Errorf("%w: %s %s is not a directory, and a link is refused", ErrUntrusted, t.name, name)
		}
		return nil, fmt.Errorf("approver: %s: %w", t.name, &os.PathError{Op: "open", Path: name, Err: err})
	}
	f := os.NewFile(uintptr(fd), name)
	fi, err := f.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("approver: %s: %w", t.name, err), f.Close())
	}
	if fault := t.fault(fi, uid); fault != "" {
		return nil, errors.Join(fmt.Errorf("%w: %s %s %s", ErrUntrusted, t.name, name, fault), f.Close())
	}
	return f, nil
}

// fault says why fi, the Fstat of the opened path, cannot be trusted by a process that runs as uid ("" if it can).
func (t trust) fault(fi os.FileInfo, uid int) string {
	if t.judge != nil {
		return t.judge(fi, uid)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !t.dir && !fi.Mode().IsRegular(): // a directory is judged by its open, which [syscall.O_DIRECTORY] refuses to be any other kind
		return "is not a regular file"
	case fi.Mode().Perm()&t.barred != 0:
		return fmt.Sprintf("has mode %04o, which gives the group or others access that it must not", fi.Mode().Perm())
	case !ok:
		return "has no owner information" // what cannot be seen is not known safe
	case int(st.Uid) != uid && (!t.rootOwn || st.Uid != 0):
		return fmt.Sprintf("is owned by uid %d, which is not the approver's user %d", st.Uid, uid)
	}
	return ""
}

func readTrusted(path string, t trust, limit int64) ([]byte, error) {
	f, err := openTrusted(path, t)
	if err != nil {
		return nil, err
	}
	return readJudged(f, t, limit)
}

// readJudged reads the whole of f and closes it. It reads no more than limit+1, so that a file that something else has filled
// costs a bounded read, and refuses one over limit.
func readJudged(f *os.File, t trust, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("approver: read %s: %w", t.name, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("approver: %s: %w", t.name, localstate.ErrTooLarge)
	}
	return raw, nil
}
