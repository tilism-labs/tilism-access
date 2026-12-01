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

// The directories that `tilism init --recover --fresh-state` makes beside an owner state directory. Each name is the state
// directory's own name, a mark and the UTC time of the run in stampLayout, so 2 state directories in 1 parent never take
// each other's.
const (
	recoveringMark = "-recovering-"
	retiredMark    = "-retired-"
	stampLayout    = "20060102T150405Z"
)

func besideAt(owner, mark string, now time.Time) string {
	return filepath.Join(filepath.Dir(owner), filepath.Base(owner)+mark+now.UTC().Format(stampLayout))
}

// RecoveringDirs are the directories beside owner in which a recovery with a fresh state began and that no swap has put in
// its place yet, in the order of their names. A link or a file of such a name is not one.
func RecoveringDirs(owner string) ([]string, error) { return dirsBeside(owner, recoveringMark) }

// RetiredDirs are the directories beside owner to which a swap retired an owner state directory ([ModeLock.SwapIn]), in the
// order of their names, which is the order of the swaps' clocks. Only a name that [RetiredSince] reads is one, so no directory
// that a person named is taken for a retired state, and a link or a file is not one.
func RetiredDirs(owner string) ([]string, error) {
	dirs, err := dirsBeside(owner, retiredMark)
	return slices.DeleteFunc(dirs, func(dir string) bool { _, ok := RetiredSince(owner, dir); return !ok }), err
}

// RetiredSince is the time of the swap that retired dir, read from its name, when dir is a name that [RetiredDirs] lists beside
// owner. It judges the paths' text alone, follows no link, reads no file, and takes both paths as cleaned.
func RetiredSince(owner, dir string) (time.Time, bool) {
	if filepath.Dir(dir) != filepath.Dir(owner) {
		return time.Time{}, false
	}
	stamp, ok := strings.CutPrefix(filepath.Base(dir), filepath.Base(owner)+retiredMark)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(stampLayout, stamp)
	if err != nil || t.Format(stampLayout) != stamp {
		return time.Time{}, false
	}
	return t, true
}

func dirsBeside(owner, mark string) ([]string, error) {
	parent := filepath.Dir(owner)
	entries, err := os.ReadDir(parent)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("localstate: %w", err)
	}
	prefix := filepath.Base(owner) + mark
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			dirs = append(dirs, filepath.Join(parent, e.Name()))
		}
	}
	return dirs, nil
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
