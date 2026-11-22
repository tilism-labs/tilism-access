// Package rootowned answers whether anyone but root can replace what is at a path: every component and symlink hop must
// be owned by root and writable by neither group nor others. A path that is not absolute and clean, or on a filesystem
// not on the platform's list of local ones, is refused.
package rootowned

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned/internal/seam"
)

const maxLinks = 40

func rootUID(uid int) bool { return seam.UIDs[uid] }

// Replaceable is whether the one entry fi can be replaced by someone other than root, by its owner and its mode. It does
// not read the entry's ACL, which fi does not carry, so a FreeBSD NFSv4 ACL is not seen.
func Replaceable(fi fs.FileInfo) bool { return unsafeEntry(fi) != "" }

// unsafeEntry says why fi can be replaced by someone other than root. There is no allowance: a sticky world-writable
// directory (/tmp) is refused like any other.
func unsafeEntry(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "has no owner information"
	}
	mode := fi.Mode().Perm()
	switch {
	case !seam.UIDs[int(st.Uid)]:
		return fmt.Sprintf("owned by uid %d, not root", st.Uid)
	case mode&0o002 != 0:
		return "world-writable"
	case mode&0o020 != 0:
		return "group-writable"
	}
	return ""
}

// They are variables only so that this package's own tests can stand a remote filesystem, a kernel one, procfs and an ACL
// in; production code cannot reach them.
var (
	fsProblem  = platformFSProblem
	kernelFS   = platformKernelFS
	procFS     = platformProcFS
	aclOf      = platformACL
	aclProblem = platformACLProblem
)

func elements(p string) []string {
	var out []string
	for _, e := range strings.Split(p, "/") {
		if e != "" && e != "." {
			out = append(out, e)
		}
	}
	return out
}

// Unclean says why p is not an absolute path equal to filepath.Clean of itself. A caller that hands a path to the
// kernel after checking only its directory needs the same test on the full path.
func Unclean(p string) string {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Sprintf("%q is not an absolute, clean path", p)
	}
	return ""
}

// Problem names why start can be replaced by someone other than root ("" if it cannot). A path that does not exist yet
// is checked through the nearest directory that does, and an entry below a directory of removable mounts is refused
// whoever owns it.
func Problem(start string) string { return problem(start, func(string) bool { return false }) }

// ReadProblem is Problem for a path that is only read, except that an entry on procfs is not judged, since the kernel
// makes procfs's files. The exception is judged for each entry of the walk by its physical path, so every hop not on
// procfs is judged; a caller that changes what is at a path asks Problem.
func ReadProblem(p string) string { return problem(p, onProcfs) }

func onProcfs(p string) bool { return (p == "/proc" || strings.HasPrefix(p, "/proc/")) && procFS(p) }

func problem(start string, exempt func(p string) bool) string {
	if why := Unclean(start); why != "" {
		return why
	}
	judge := checked(func(p string, fi os.FileInfo) verdict {
		if why := unsafeEntry(fi); why != "" {
			return verdict{why: why}
		}
		if removable(p) {
			return verdict{why: "below a directory where udisks mounts the disks that a user plugs in, whose owners that user chose"}
		}
		return verdict{why: aclProblem(p)}
	})
	v, _, _ := walk("/", "", start, func(p string, fi os.FileInfo) verdict {
		if exempt(p) {
			return verdict{}
		}
		return judge(p, fi)
	})
	return v.why
}

// removableMounts are where udisks mounts a removable disk, whose files keep the owners that its filesystem holds,
// which whoever made it chose, so a root-owned file there proves nothing.
var removableMounts = []string{"/media/", "/run/media/"}

func removable(p string) bool {
	return slices.ContainsFunc(removableMounts, func(m string) bool { return strings.HasPrefix(p, m) })
}

// Account is 1 account that [Account.Problem] judges for: its uid and every gid it holds. GetFACL is `getfacl -hnq p`
// through the runner, for a platform whose ACLs only getfacl reads, and nil there leaves every ACL unread.
type Account struct {
	UID     int
	GIDs    []int
	GetFACL func(p string) ([]byte, error)
}

// Problem names why the account can change what is at start, a directory above it, or the target of a link on the way
// ("" if it cannot); an entry that cannot be examined counts too, and sets unread. root stands for the host's "/", and
// a non-empty tree is the directory a chroot or RootDirectory= makes "/", so that a link the tree holds is never
// followed on the host.
func (a Account) Problem(root, tree, start string) (why string, unread bool) {
	if why := badStart(root, tree, start); why != "" {
		return why, false
	}
	v, _, _ := walk(root, tree, start, checked(a.judge))
	return v.why, v.unread
}

// ArgProblem is [Account.Problem] for a path that root only reads or acts on, so only a regular file that exists can
// give the account a way in by being changed. A directory, a path that is not there, a device and a file the kernel
// makes up are not judged, and a path that cannot be examined is judged in full.
func (a Account) ArgProblem(root, tree, start string) (why string, unread bool) {
	if why := badStart(root, tree, start); why != "" {
		return why, false
	}
	v, leaf, at := walk(root, tree, start, func(string, os.FileInfo) verdict { return verdict{} })
	if v.why == "" && (leaf == nil || !leaf.Mode().IsRegular() || kernelFS(at)) {
		return "", false
	}
	return a.Problem(root, tree, start)
}

func badStart(root, tree, start string) string {
	if why := Unclean(root); why != "" {
		return why
	}
	if tree != "" && !filepath.IsAbs(tree) {
		return fmt.Sprintf("%q is not an absolute path", tree)
	}
	if !filepath.IsAbs(start) {
		return fmt.Sprintf("%q is not an absolute path", start)
	}
	return ""
}

// judge is the account's verdict on the entry fi at p. It is sticky when the account can only add names to it: a sticky
// directory that it may write and does not own.
func (a Account) judge(p string, fi os.FileInfo) verdict {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return verdict{why: "has no owner information", unread: true}
	}
	mode := fi.Mode()
	why := ""
	switch {
	case int(st.Uid) == a.UID:
		return verdict{why: "owned by the account"}
	case mode&0o002 != 0:
		why = "world-writable"
	case mode&0o020 != 0 && slices.Contains(a.GIDs, int(st.Gid)):
		why = "writable by a group of the account"
	default:
		entries, err := aclOf(p, a.GetFACL)
		switch {
		case err != nil:
			return verdict{why: "under an ACL that cannot be read: " + err.Error(), unread: true}
		case a.aclWrites(entries, int(st.Gid)):
			why = "writable by the account through its ACL"
		}
	}
	return verdict{why: why, sticky: why != "" && mode.IsDir() && mode&fs.ModeSticky != 0}
}

type verdict struct {
	why            string
	sticky, unread bool
}

type judgeFn func(p string, fi os.FileInfo) verdict

// unexamined is the verdict on an entry whose Lstat or readlink failed: fail closed.
func unexamined(p string, err error) verdict {
	return verdict{why: fmt.Sprintf("%s cannot be examined: %v", p, err), unread: true}
}

// walk follows start the way the kernel does, one element at a time from root, judging every entry and keeping the
// physical directory reached, so a symlink splices its target in and ".." is the physical parent. Cleaning a path
// lexically would give another answer whenever an earlier hop was a link.
func walk(root, tree, start string, judge judgeFn) (v verdict, leaf os.FileInfo, at string) {
	resolved, rest, inside, links := root, elements(start), []string(nil), 0
	if tree != "" {
		rest, inside = elements(tree), rest
	}
	fi, err := os.Lstat(root)
	if err != nil {
		return unexamined(root, err), nil, ""
	}
	leaf = fi
	adds := judge(root, fi)
	if adds.why != "" && !adds.sticky {
		return adds, nil, ""
	}
	floor, floorAdds := root, adds
	for len(rest) > 0 || len(inside) > 0 {
		if len(rest) == 0 {
			floor, floorAdds, rest, inside = resolved, adds, inside, nil
			continue
		}
		name := rest[0]
		rest = rest[1:]
		p := filepath.Join(resolved, name)
		if name == ".." {
			p = resolved
			if resolved != floor {
				p = filepath.Dir(resolved)
			}
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
				return adds, nil, "" // nothing is there yet, so it is as safe as the directory it would be made in
			}
			return unexamined(p, err), nil, ""
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			v := judge(p, fi)
			if v.why != "" && !v.sticky {
				return v, nil, ""
			}
			adds, resolved, leaf = v, p, fi
			continue
		}
		// A link's own mode bits mean nothing: replacing it needs write access to its directory, unless that directory
		// only lets names be added and the link may be the account's own.
		if adds.why != "" {
			return adds, nil, ""
		}
		if links++; links > maxLinks {
			return verdict{why: fmt.Sprintf("%s is part of a symbolic link loop", p)}, nil, ""
		}
		t, err := os.Readlink(p)
		if err != nil {
			return unexamined(p, err), nil, ""
		}
		if filepath.IsAbs(t) {
			resolved, adds = floor, floorAdds
		}
		rest = append(elements(t), rest...)
		leaf = nil
	}
	return adds, leaf, resolved
}

// checked is judge with the filesystem test of check, so that an entry on a filesystem that cannot vouch for its owners
// is refused whoever asks.
func checked(judge judgeFn) judgeFn {
	return func(p string, fi os.FileInfo) verdict { return check(p, fi, judge) }
}

// check is judge's verdict on the entry fi at p, or a refusal when the entry sits on a filesystem that cannot say who
// owns it. The refusal names the path and the rule only, and not the entry's mode or group, which a path that only root
// may list would otherwise show.
func check(p string, fi os.FileInfo, judge judgeFn) verdict {
	if v := judge(p, fi); v.why != "" {
		v.why = fmt.Sprintf("%s is %s", p, v.why)
		return v
	}
	if why := fsProblem(p); why != "" {
		return verdict{why: fmt.Sprintf("%s %s", p, why)}
	}
	return verdict{}
}
