// Package ownerwarn decides whether an agent could change the owner's tlmaccess state, and holds the words of the warning.
// It warns and never refuses, and it never imports internal/client, since the agent's own process calls it.
package ownerwarn

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// DangerLine is the line init and every status print while an agent and the owner key share an OS user. A yes at
// init does not silence it.
const DangerLine = "An agent here runs as the user that holds your owner key. Run it as a separate user."

// maxEntries bounds the walk, and a walk that reaches it warns. It is not raised for owners with hundreds of servers,
// because the walk only warns and a raised cap lets a hostile tree cost more of the agent's time.
const maxEntries = 10000

// CanWrite reports whether the running process could change the owner state in dir: the directory, anything in it, or
// any directory above it up to and including the home directory. When it can't finish the walk it answers yes, since a
// danger that is missed is worse than one that is shown.
func CanWrite(dir string) bool {
	home, _ := os.UserHomeDir()
	return canWrite(dir, home, maxEntries, os.Geteuid())
}

func canWrite(dir, home string, limit, euid int) bool {
	w := &walk{homes: []string{home}, left: limit, euid: euid, seen: map[string]bool{}}
	if real, err := filepath.EvalSymlinks(home); err == nil {
		w.homes = append(w.homes, real)
	}
	abs, err := filepath.Abs(dir)
	return err != nil || w.tree(abs)
}

type walk struct {
	homes []string
	left  int
	euid  int
	seen  map[string]bool
}

func (w *walk) tree(p string) bool {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		// An agent under another user meets EACCES here whenever the default 0700 directories hide p, and then a
		// group-writable ~/.config or home decides the answer.
		return !nothingToReach(err) || w.parents(p) || w.beyondLink(p)
	}
	if w.seen[real] {
		return false
	}
	w.seen[real] = true
	fi, err := os.Lstat(real)
	if err != nil {
		return !nothingToReach(err)
	}
	return w.parents(p) || w.parents(real) || w.inside(real, fi.Mode().Type())
}

func (w *walk) parents(p string) bool {
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if w.writable(d) {
			return true
		}
		if slices.Contains(w.homes, d) || d == filepath.Dir(d) {
			return false
		}
	}
}

func (w *walk) inside(p string, typ fs.FileMode) bool {
	if w.left--; w.left < 0 {
		return true
	}
	switch {
	case typ&fs.ModeSymlink != 0:
		return w.tree(p)
	case w.writable(p):
		return true
	case !typ.IsDir():
		return false
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		// A directory it may search but not list can hold anything. One it may not search holds nothing it can reach.
		return !nothingToReach(err) || access(p, unix.X_OK) == nil
	}
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return w.inside(filepath.Join(p, e.Name()), e.Type()) })
}

// beyondLink reports whether p passes through a link to something that is not there, which the process could create
// wherever it can write. A link that EvalSymlinks could not follow for another reason answers no here, because tree has
// already said yes for it.
func (w *walk) beyondLink(p string) bool {
	var chain []string
	for d := p; ; d = filepath.Dir(d) {
		chain = append(chain, d)
		if d == filepath.Dir(d) {
			break
		}
	}
	for _, link := range slices.Backward(chain) {
		target, err := os.Readlink(link)
		if _, statErr := os.Stat(link); err != nil || !errors.Is(statErr, fs.ErrNotExist) {
			continue
		}
		if !filepath.IsAbs(target) {
			dir := filepath.Dir(link)
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				dir = real
			}
			target = filepath.Join(dir, target)
		}
		return w.tree(target)
	}
	return false
}

// writable reports whether the process could write p, or could not be shown unable to.
func (w *walk) writable(p string) bool {
	err := access(p, unix.W_OK)
	if errors.Is(err, unix.EACCES) && w.owns(p) {
		return true // the owner can chmod it, whatever its mode says
	}
	return answer(err)
}

// owns reports whether the effective uid owns p, after symlinks, and false when it can't look.
func (w *walk) owns(p string) bool {
	uid, err := ownerOf(p)
	return err == nil && int(uid) == w.euid
}

// answer turns the error of the kernel's write check into the verdict. ENOSYS and EPERM are a yes, since the only other
// way to answer is mode bits that ignore ACLs, and a read-only file system is a no even for an owner.
func answer(err error) bool {
	switch {
	case err == nil, errors.Is(err, unix.EPERM):
		return true
	case errors.Is(err, unix.EROFS):
		return false
	}
	return !nothingToReach(err)
}

func nothingToReach(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) || errors.Is(err, unix.ENOTDIR)
}

// SameUser reports whether the owner state and the agent directory belong to one OS user, for the owner's status, where
// CanWrite is always yes. When it can't look at either path it answers yes, so that status shows the danger line.
func SameUser(stateDir, agentDir string) bool { return sameUser(ownerOf, stateDir, agentDir) }

func sameUser(uidOf func(string) (uint32, error), a, b string) bool {
	ua, errA := uidOf(a)
	ub, errB := uidOf(b)
	return errA != nil || errB != nil || ua == ub
}

func ownerOf(p string) (uint32, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("ownerwarn: no owner in the file's stat")
	}
	return st.Uid, nil
}
