package ownerwarn

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type locked struct {
	home, config, state string
}

func newLocked(t *testing.T) locked {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can write everything, so no tree is clean for it. Run as an unprivileged user")
	}
	home := t.TempDir()
	l := locked{home: home, config: filepath.Join(home, ".config"), state: filepath.Join(home, ".config", "tilism", "owner")}
	if err := os.MkdirAll(l.state, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"state.json", "lock"} {
		if err := os.WriteFile(filepath.Join(l.state, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { setModes(t, home, 0o700, 0o600) })
	setModes(t, home, 0o500, 0o400)
	return l
}

func setModes(t *testing.T, root string, dirMode, fileMode fs.FileMode) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.Type()&fs.ModeSymlink != 0:
			return nil
		case d.IsDir():
			return os.Chmod(p, dirMode) //nolint:gosec // G122: the tree is the test's own temporary directory
		}
		return os.Chmod(p, fileMode) //nolint:gosec // G122: the tree is the test's own temporary directory
	})
	if err != nil {
		t.Fatal(err)
	}
}

func chmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestCanWrite(t *testing.T) {
	const bigCap = 1000
	tests := []struct {
		name  string
		limit int
		open  func(t *testing.T, l locked) string
		want  bool
	}{
		{"a clean tree", bigCap, func(*testing.T, locked) string { return "" }, false},
		{"a state directory that is not there", bigCap, func(t *testing.T, l locked) string { return filepath.Join(l.home, "missing") }, false},
		{"a writable state directory", bigCap, func(t *testing.T, l locked) string { chmod(t, l.state, 0o700); return "" }, true},
		{"a writable file in it", bigCap, func(t *testing.T, l locked) string { chmod(t, filepath.Join(l.state, "state.json"), 0o600); return "" }, true},
		{"a writable parent", bigCap, func(t *testing.T, l locked) string { chmod(t, l.config, 0o700); return "" }, true},
		{"a writable home directory, which the walk includes", bigCap, func(t *testing.T, l locked) string { chmod(t, l.home, 0o700); return "" }, true},
		{"a walk the entry cap stops", 2, func(*testing.T, locked) string { return "" }, true},
		{"a directory it may search but not list", bigCap, func(t *testing.T, l locked) string {
			sub := filepath.Join(l.state, "sub")
			chmod(t, l.state, 0o700)
			if err := os.Mkdir(sub, 0o100); err != nil {
				t.Fatal(err)
			}
			chmod(t, l.state, 0o500)
			return ""
		}, true},
		{"a directory it may not search", bigCap, func(t *testing.T, l locked) string {
			chmod(t, l.state, 0o700)
			if err := os.Mkdir(filepath.Join(l.state, "sub"), 0o000); err != nil {
				t.Fatal(err)
			}
			chmod(t, l.state, 0o500)
			return ""
		}, false},
		{"a symlinked state directory whose target is read-only", bigCap, func(t *testing.T, l locked) string {
			return linkTo(t, l, 0o500)
		}, false},
		{"a symlinked state directory whose target is writable", bigCap, func(t *testing.T, l locked) string {
			return linkTo(t, l, 0o700)
		}, true},
		{"a symlink inside the state to a file whose directory is writable", bigCap, func(t *testing.T, l locked) string {
			other := filepath.Join(l.home, "other")
			chmod(t, l.home, 0o700)
			if err := os.Mkdir(other, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(other, "key")
			if err := os.WriteFile(target, nil, 0o400); err != nil {
				t.Fatal(err)
			}
			chmod(t, l.state, 0o700)
			if err := os.Symlink(target, filepath.Join(l.state, "key")); err != nil {
				t.Fatal(err)
			}
			setModes(t, l.home, 0o500, 0o400)
			chmod(t, other, 0o700)
			return ""
		}, true},
		{"a state it can't reach, below a writable ~/.config", bigCap, func(t *testing.T, l locked) string {
			chmod(t, l.config, 0o700)
			chmod(t, filepath.Dir(l.state), 0o000)
			return ""
		}, true},
		{"a state it can't reach, below read-only directories", bigCap, func(t *testing.T, l locked) string {
			chmod(t, filepath.Dir(l.state), 0o000)
			return ""
		}, false},
		{"a state that is a link to a place it can create", bigCap, func(t *testing.T, l locked) string {
			open := filepath.Join(l.home, "open")
			chmod(t, l.home, 0o700)
			chmod(t, filepath.Dir(l.state), 0o700)
			chmod(t, l.state, 0o700)
			if err := os.RemoveAll(l.state); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(open, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(open, "gone"), l.state); err != nil {
				t.Fatal(err)
			}
			setModes(t, l.home, 0o500, 0o400)
			chmod(t, open, 0o700)
			return ""
		}, true},
		{"a state below a link that leads to a place it can create", bigCap, func(t *testing.T, l locked) string {
			open, parent := filepath.Join(l.home, "open"), filepath.Dir(l.state)
			chmod(t, l.home, 0o700)
			chmod(t, l.config, 0o700)
			chmod(t, parent, 0o700)
			chmod(t, l.state, 0o700)
			if err := os.RemoveAll(parent); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(open, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(open, "gone"), parent); err != nil {
				t.Fatal(err)
			}
			setModes(t, l.home, 0o500, 0o400)
			chmod(t, open, 0o700)
			return ""
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newLocked(t)
			state := tc.open(t, l)
			if state == "" {
				state = l.state
			}
			if got := canWrite(state, l.home, tc.limit, stranger()); got != tc.want {
				t.Errorf("canWrite = %v, want %v", got, tc.want)
			}
		})
	}
}

func stranger() int { return os.Geteuid() + 1 }

func TestAnEntryTheEffectiveUidOwnsIsWritableWhateverItsMode(t *testing.T) {
	l := newLocked(t)
	for euid, want := range map[int]bool{os.Geteuid(): true, stranger(): false} {
		if got := canWrite(l.state, l.home, 1000, euid); got != want {
			t.Errorf("canWrite as uid %d over a read-only tree = %v, want %v", euid, got, want)
		}
	}
}

func TestAnAnswerTheKernelCannotGiveIsYes(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, true},
		{unix.EACCES, false},
		{unix.ENOENT, false},
		{unix.EROFS, false},
		{unix.ENOSYS, true},
		{unix.EPERM, true},
	}
	for _, tc := range tests {
		if got := answer(tc.err); got != tc.want {
			t.Errorf("answer(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func linkTo(t *testing.T, l locked, targetMode fs.FileMode) string {
	t.Helper()
	target := filepath.Join(l.home, "elsewhere")
	chmod(t, l.home, 0o700)
	chmod(t, filepath.Dir(l.state), 0o700)
	chmod(t, l.state, 0o700)
	if err := os.Rename(l.state, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, l.state); err != nil {
		t.Fatal(err)
	}
	setModes(t, l.home, 0o500, 0o400)
	chmod(t, target, targetMode)
	return l.state
}

func TestSameUser(t *testing.T) {
	uids := map[string]uint32{"/owner": 1000, "/agent": 1000, "/other": 1001}
	uidOf := func(p string) (uint32, error) {
		if uid, ok := uids[p]; ok {
			return uid, nil
		}
		return 0, fs.ErrNotExist
	}
	tests := []struct {
		name         string
		state, agent string
		want         bool
	}{
		{"one user owns both", "/owner", "/agent", true},
		{"another user owns the agent directory", "/owner", "/other", false},
		{"the agent directory can't be looked at", "/owner", "/missing", true},
		{"the owner state can't be looked at", "/missing", "/agent", true},
		{"neither can be looked at", "/missing", "/gone", true},
	}
	for _, tc := range tests {
		if got := sameUser(uidOf, tc.state, tc.agent); got != tc.want {
			t.Errorf("%s: sameUser = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSameUserReadsTheOwnerFromTheFilesystem(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if !SameUser(a, b) {
		t.Error("SameUser should be true for 2 directories of this user")
	}
	if _, err := ownerOf(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ownerOf a missing path = %v, want ErrNotExist", err)
	}
}
