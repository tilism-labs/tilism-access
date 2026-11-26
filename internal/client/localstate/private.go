package localstate

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// PrivateFileFault says why fi, the Fstat of the open file, cannot be a private file of the user uid, or "" if it can: it is
// not a regular file, someone else owns it, or the group or others have any access to it. Judging the open file means no
// rename comes between the judgement and the use.
func PrivateFileFault(fi os.FileInfo, uid int) string { return privateFault(fi, uid, false) }

// PrivateDirFault is [PrivateFileFault] for a directory that only its owner may reach (0700). The caller opens the directory
// with O_NOFOLLOW and O_DIRECTORY, so that a link to a private directory is refused before the Fstat is judged, as
// [OpenPrivateDir] does.
func PrivateDirFault(fi os.FileInfo, uid int) string { return privateFault(fi, uid, true) }

// ErrNotPrivateDir is a directory that [OpenPrivateDir] refuses: a link, a file that is no directory, or a directory that
// someone else may reach.
var ErrNotPrivateDir = errors.New("is not private to you")

// OpenPrivateDir opens dir with O_NOFOLLOW and O_DIRECTORY and holds the open directory's Fstat to [PrivateDirFault], so a
// link is refused and no rename comes between the judgement and the use. A refusal is [ErrNotPrivateDir], and a missing
// directory is [fs.ErrNotExist]. The caller closes the directory.
func OpenPrivateDir(dir string) (*os.File, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) //nolint:gosec // G304: a directory of the state that the caller names
	switch {
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.EMLINK):
		return nil, fmt.Errorf("%s is a link or not a directory, so it %w", strconv.Quote(dir), ErrNotPrivateDir)
	case err != nil:
		return nil, err
	}
	fi, err := d.Stat()
	if err == nil {
		if why := PrivateDirFault(fi, os.Geteuid()); why != "" {
			err = fmt.Errorf("%s %s, so it %w", strconv.Quote(dir), why, ErrNotPrivateDir)
		}
	}
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

func privateFault(fi os.FileInfo, uid int, dir bool) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case dir && !fi.IsDir():
		return "is not a directory"
	case !dir && !fi.Mode().IsRegular():
		return "is not a regular file"
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Sprintf("has mode %04o, which gives the group or others access that it must not", fi.Mode().Perm())
	case !ok:
		return "has no owner information" // what cannot be seen is not known safe
	case int(st.Uid) != uid:
		return fmt.Sprintf("is owned by uid %d, not by the user it runs as (%d)", st.Uid, uid)
	}
	return ""
}
