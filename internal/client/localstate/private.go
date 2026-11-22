package localstate

import (
	"fmt"
	"os"
	"syscall"
)

// PrivateFileFault says why fi, the Fstat of the open file, cannot be a private file of the user uid, or "" if it can: it is
// not a regular file, someone else owns it, or the group or others have any access to it. Judging the open file means no
// rename comes between the judgement and the use.
func PrivateFileFault(fi os.FileInfo, uid int) string { return privateFault(fi, uid, false) }

// PrivateDirFault is [PrivateFileFault] for a directory that only its owner may reach (0700). The caller opens the directory
// with O_NOFOLLOW and O_DIRECTORY, so that a link to a private directory is refused before the Fstat is judged.
func PrivateDirFault(fi os.FileInfo, uid int) string { return privateFault(fi, uid, true) }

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
