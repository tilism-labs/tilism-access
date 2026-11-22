//go:build unix

package spool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Every open here is relative to a directory the caller already holds and checked, and never follows a link at the
// last element, so a name that sync chose cannot lead out of the directory it was found in.

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// Reason is why a spool file was not accepted, and the error of a read that refused the file.
type Reason string

const (
	RefusedSymlink  Reason = "symlink"
	RefusedType     Reason = "type"
	RefusedMount    Reason = "mount" // an entry on another filesystem, which is left in place
	RefusedOwner    Reason = "owner" // not owned by sync's uid
	RefusedLinks    Reason = "links" // nlink is not 1
	RefusedSize     Reason = "size"  // over the read cap, or grew past it while it was read
	RefusedRead     Reason = "read"
	RefusedEnvelope Reason = "envelope"
	RefusedBuild    Reason = "build"
	RefusedKind     Reason = "kind"
)

func (r Reason) Error() string { return "spool file refused: " + string(r) }

// deviceOf is the device that st is on, as the 1 type that this package compares devices in. Stat_t.Dev is a uint64 on
// Linux and FreeBSD and an int32 on darwin.
func deviceOf(st *unix.Stat_t) uint64 {
	return uint64(st.Dev) //nolint:unconvert // a conversion only on darwin, where Dev is int32
}

// openDir opens name under parent as a directory, and returns it with its stat. A link there fails the open.
func openDir(parent int, name string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat(parent, name, dirFlags, 0)
	if err != nil {
		return -1, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}

// readRegular reads name in dir, which must be a regular file with 1 link, owned by owner, of at most max bytes, and
// decides on the open file's own stat, opened without blocking so a swapped-in FIFO holds nothing up. A refusal is a
// Reason, and a missing file is an error that Is os.ErrNotExist.
func readRegular(dir int, name string, owner int, max int64) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, RefusedSymlink
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, RefusedType
	case int(st.Uid) != owner:
		return nil, RefusedOwner
	case st.Nlink != 1:
		return nil, RefusedLinks
	case st.Size > max:
		return nil, RefusedSize
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, RefusedSize
	}
	return b, nil
}

// listNames returns up to n names in dir, and whether it holds more. It reads at most n+1 entries, so what it holds is
// bounded by n and not by the directory.
func listNames(dir, n int) ([]string, bool, error) {
	fd, err := unix.Openat(dir, ".", dirFlags, 0)
	if err != nil {
		return nil, false, fmt.Errorf("spool: list: %w", err)
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer func() { _ = f.Close() }()
	var names []string
	for len(names) <= n {
		batch, err := f.Readdirnames(min(256, n+1-len(names)))
		names = append(names, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, fmt.Errorf("spool: list: %w", err)
		}
	}
	if len(names) > n {
		return names[:n], true, nil
	}
	return names, false, nil
}

// maxWalkDepth is how deep removeTree goes below a top-level entry. Each level holds 1 open descriptor until the walk
// returns, so without this a chain of directories that sync made could use up the descriptors the run needs.
const maxWalkDepth = 16

// removeTree unlinks name in dir and reports whether it is gone, never following a link or leaving the filesystem whose
// device is dev. Each name a level lists is charged to *budget, which all the calls of a run share, and what the walk
// cannot reach stays for the next run.
func removeTree(dir int, name string, dev uint64, depth int, budget *int) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errors.Is(err, unix.ENOENT)
	}
	if deviceOf(&st) != dev {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Unlinkat(dir, name, 0) == nil
	}
	if depth >= maxWalkDepth {
		return false
	}
	fd, dst, err := openDir(dir, name)
	if err != nil {
		return false // swapped for a link or another type since the stat: the next run sees it as it is
	}
	defer func() { _ = unix.Close(fd) }()
	if deviceOf(&dst) != dev {
		return false
	}
	if children, _, err := listNames(fd, *budget); err == nil {
		*budget -= len(children)
		for _, c := range children {
			removeTree(fd, c, dev, depth+1, budget)
		}
	}
	return unix.Unlinkat(dir, name, unix.AT_REMOVEDIR) == nil
}

// makeDir makes the directory name in parent, owned by uid and gid (-1 leaves the group) with exactly mode, and does
// nothing when it cannot be made, because the open that follows will say why not.
func makeDir(parent int, name string, uid, gid int, mode uint32) error {
	if unix.Mkdirat(parent, name, mode) != nil {
		return nil
	}
	fd, _, err := openDir(parent, name)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return unix.Fchmod(fd, mode)
}

func unlinkFile(dir int, name string) error {
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// writeAtomic puts data at name in dir, owned by uid and gid with exactly mode, so that name is always a whole old or a
// whole new file. A mode with a bit outside the permission bits is refused, because a setuid or setgid file is never
// what the spool means to write.
func writeAtomic(dir int, name string, data []byte, mode uint32, uid, gid int) error {
	tmp, err := writeTemp(dir, name, data, mode, uid, gid)
	if err != nil {
		return err
	}
	if err = unix.Renameat(dir, tmp, dir, name); err == nil {
		err = unix.Fsync(dir)
	}
	if err != nil {
		_ = unix.Unlinkat(dir, tmp, 0)
		return fmt.Errorf("spool: write %s: %w", name, err)
	}
	return nil
}

// renameIn renames from to to, both in dir, so that to is a whole old or a whole new file. Neither name may hold a slash.
func renameIn(dir int, from, to string) error { return unix.Renameat(dir, from, dir, to) }

// moveInto renames tmp in dir to rel under base. base is root's at BaseMode, so no one but root can swap the directory
// that rel names, which the caller checked by a stat that follows no link.
func moveInto(dir int, tmp string, base int, rel string) error {
	return unix.Renameat(dir, tmp, base, rel)
}

// writeTemp writes data to a new temporary file for name in dir, owned by uid and gid with exactly mode and synced, and
// returns its name. A failure removes it, and a mode with a bit outside the permission bits is refused.
func writeTemp(dir int, name string, data []byte, mode uint32, uid, gid int) (tmp string, err error) {
	if mode&^0o777 != 0 {
		return "", fmt.Errorf("spool: write %s: mode %#o has bits other than permission bits", name, mode)
	}
	if tmp, err = tempName(name); err != nil {
		return "", fmt.Errorf("spool: write %s: %w", name, err)
	}
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", fmt.Errorf("spool: write %s: %w", name, err)
	}
	if err := fill(os.NewFile(uintptr(fd), tmp), data, mode, uid, gid); err != nil {
		_ = unix.Unlinkat(dir, tmp, 0)
		return "", fmt.Errorf("spool: write %s: %w", name, err)
	}
	return tmp, nil
}

// fill writes data to the new temporary file f and only then gives it to uid and gid at mode, so that until the data is
// whole sync cannot open it. The mode goes through fchmod(2) because os.File.Chmod keeps only the permission bits of a
// uint32.
func fill(f *os.File, data []byte, mode uint32, uid, gid int) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = unix.Fchmod(int(f.Fd()), mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

const tempLen = 16

// tempName is the name of a temporary file for name: a dot, which sync skips, then name and 8 random bytes in hex.
func tempName(name string) (string, error) {
	var r [tempLen / 2]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	return "." + name + "." + hex.EncodeToString(r[:]), nil
}

// isTemp is whether a file name is one that tempName makes, so that a hidden file that something else keeps is never
// taken for a leftover.
func isTemp(name string) bool {
	i := len(name) - tempLen - 1
	return i > 1 && name[0] == '.' && name[i] == '.' && strings.Trim(name[i+1:], "0123456789abcdef") == ""
}
