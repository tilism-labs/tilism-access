package localstate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The directories that `tlmaccess init --recover --fresh-state` makes beside an owner state directory, and the 1 that `tlmaccess
// state end-account` renames it to. Each name is the state directory's own name, a mark and the UTC time of the run in
// stampLayout, so 2 state directories in 1 parent never take each other's.
const (
	recoveringMark = "-recovering-"
	retiredMark    = "-retired-"
	endedMark      = "-ended-"
	stampLayout    = "20060102T150405Z"
)

func besideAt(owner, mark string, now time.Time) string {
	return filepath.Join(filepath.Dir(owner), filepath.Base(owner)+mark+now.UTC().Format(stampLayout))
}

// RecoveringDirs are the directories beside owner in which a recovery with a fresh state began and that no swap has put in its
// place yet, in the order of their names. Only a name that [MakeRecoveringDir] makes is one, so no directory that a person
// named is taken up or deleted, and a link or a file is not one.
func RecoveringDirs(owner string) ([]string, error) {
	return stampedNames(owner, recoveringMark, fs.DirEntry.IsDir)
}

// RetiredDirs are the directories beside owner to which a swap retired an owner state directory ([ModeLock.SwapIn]), in the
// order of their names, which is the order of the swaps' clocks. Only a name that [RetiredSince] reads is one, so no directory
// that a person named is taken for a retired state, and a link or a file is not one.
func RetiredDirs(owner string) ([]string, error) {
	return stampedNames(owner, retiredMark, fs.DirEntry.IsDir)
}

// EndedNames are the names beside owner that `tlmaccess state end-account` gives an owner state directory when it renames it
// ([ModeLock.EndOwner]) and that are still there, in the order of the runs' clocks. Unlike [RetiredDirs], a link or a file of
// such a name is listed too, so that the command refuses it by name.
func EndedNames(owner string) ([]string, error) {
	return stampedNames(owner, endedMark, func(fs.DirEntry) bool { return true })
}

func stampedNames(owner, mark string, keep func(fs.DirEntry) bool) ([]string, error) {
	names, err := namesBeside(owner, mark, keep)
	return slices.DeleteFunc(names, func(name string) bool { _, ok := stampedSince(owner, name, mark); return !ok }), err
}

// RetiredSince is the time of the swap that retired dir, read from its name, when dir is a name that [RetiredDirs] lists beside
// owner. It judges the paths' text alone, follows no link, reads no file, and takes both paths as cleaned.
func RetiredSince(owner, dir string) (time.Time, bool) { return stampedSince(owner, dir, retiredMark) }

func stampedSince(owner, dir, mark string) (time.Time, bool) {
	if filepath.Dir(dir) != filepath.Dir(owner) {
		return time.Time{}, false
	}
	stamp, ok := strings.CutPrefix(filepath.Base(dir), filepath.Base(owner)+mark)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(stampLayout, stamp)
	if err != nil || t.Format(stampLayout) != stamp {
		return time.Time{}, false
	}
	return t, true
}

// An entry's type is the one that the parent's listing gives, which follows no link.
func namesBeside(owner, mark string, keep func(fs.DirEntry) bool) ([]string, error) {
	parent := filepath.Dir(owner)
	entries, err := os.ReadDir(parent)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("localstate: %w", err)
	}
	prefix := filepath.Base(owner) + mark
	var names []string
	for _, e := range entries {
		if keep(e) && strings.HasPrefix(e.Name(), prefix) {
			names = append(names, filepath.Join(parent, e.Name()))
		}
	}
	return names, nil
}

// MakeRecoveringDir makes the directory beside owner in which a recovery with a fresh state runs until its swap, and
// returns its path. A directory of that name that exists already is an error.
func MakeRecoveringDir(owner string, now time.Time) (string, error) {
	dir := besideAt(owner, recoveringMark, now)
	if err := os.Mkdir(dir, dirMode); err != nil {
		return "", fmt.Errorf("localstate: %w", err)
	}
	return dir, nil
}

// SwapIn renames an existing owner directory p.Owner to a retired directory stamped with now, then renames recovering to
// p.Owner, so a rerun after a crash between the 2 finishes the swap. retired is "" whenever the first rename did not happen, on
// an error too. A caller that swaps out an existing owner directory also holds the login certificate's lock ([TryEnsure]).
func (*ModeLock) SwapIn(p Paths, recovering string, now time.Time) (retired string, err error) {
	switch _, err := os.Lstat(p.Owner); {
	case err == nil:
		to := besideAt(p.Owner, retiredMark, now)
		if err := os.Rename(p.Owner, to); err != nil {
			return "", fmt.Errorf("localstate: retire the owner state directory: %w", err)
		}
		retired = to
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("localstate: %w", err)
	}
	if err := os.Rename(recovering, p.Owner); err != nil {
		return retired, fmt.Errorf("localstate: put the recovered state in place: %w", err)
	}
	return retired, syncDir(filepath.Dir(p.Owner))
}

// EndOwner renames p.Owner in 1 rename to the ended directory stamped with now ([EndedNames]), and returns owner and ensure,
// which go with the directory, as its [RetiredLock]. ended is set once the rename has happened, on an error too, and "" when
// it did not. held is nil on every error, and owner and ensure are then still the caller's.
func (*ModeLock) EndOwner(p Paths, owner *OwnerLock, ensure *EnsureLock, now time.Time) (ended string, held *RetiredLock, err error) {
	to := besideAt(p.Owner, endedMark, now)
	switch _, err := os.Lstat(to); {
	case err == nil:
		return "", nil, fmt.Errorf("localstate: %s exists already, so the owner state directory was not renamed to it", to)
	case !errors.Is(err, fs.ErrNotExist):
		return "", nil, fmt.Errorf("localstate: %w", err)
	}
	if err := os.Rename(p.Owner, to); err != nil {
		return "", nil, fmt.Errorf("localstate: end the owner state directory: %w", err)
	}
	if err := syncDir(filepath.Dir(p.Owner)); err != nil {
		return to, nil, err
	}
	held, err = rootRetired(to, owner, ensure)
	return to, held, err
}
