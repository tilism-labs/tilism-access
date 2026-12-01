package localstate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestARetiredLockTakesOnlyARootThatHoldsTheLockedFile(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	mode, err := LockMode(Paths{ModeLock: filepath.Join(parent, "mode.lock")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mode.Release() }()
	locked, other := filepath.Join(parent, "locked"), filepath.Join(parent, "other")
	held := map[string]*OwnerLock{}
	for _, dir := range []string{locked, other} {
		l, err := mode.LockOwner(Paths{Owner: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Release() }()
		held[dir] = l
	}
	for _, tc := range []struct {
		name, root string
		want       error
	}{
		{"the directory that is locked", locked, nil},
		{"another directory with a lock file of its own", other, ErrNotPrivateDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := OpenPrivateRoot(tc.root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if err := held[locked].heldIn(root); !errors.Is(err, tc.want) {
				t.Fatalf("heldIn of %s is %v, want %v", tc.root, err, tc.want)
			}
		})
	}
}

func TestRetiredSinceReadsOnlyANameBesideTheOwnerDirectoryWithATimeThatReadsBack(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	owner := filepath.Join(parent, "owner")
	tests := []struct {
		name, dir string
		since     time.Time
	}{
		{"a retired directory", filepath.Join(parent, "owner-retired-20261123T110800Z"), time.Date(2026, 11, 23, 11, 8, 0, 0, time.UTC)},
		{"a later one", filepath.Join(parent, "owner-retired-20261124T090000Z"), time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)},
		{"a directory in another parent", filepath.Join(parent, "x", "owner-retired-20261123T110800Z"), time.Time{}},
		{"the retired directory of another state directory", filepath.Join(parent, "other-retired-20261123T110800Z"), time.Time{}},
		{"a name with no time", filepath.Join(parent, "owner-retired-old"), time.Time{}},
		{"a time with a fraction of a second, which parses and does not format back", filepath.Join(parent, "owner-retired-20261123T110800.5Z"), time.Time{}},
	}
	var listed []string
	for _, tc := range tests {
		since, ok := RetiredSince(owner, tc.dir)
		if ok != !tc.since.IsZero() || !since.Equal(tc.since) {
			t.Errorf("%s: RetiredSince(%s) = %v, %v, want %v", tc.name, tc.dir, since, ok, tc.since)
		}
		if filepath.Dir(tc.dir) == parent {
			if err := os.Mkdir(tc.dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if ok {
			listed = append(listed, tc.dir)
		}
	}
	if got, err := RetiredDirs(owner); err != nil || !slices.Equal(got, listed) {
		t.Errorf("RetiredDirs = %v, %v, want %v", got, err, listed)
	}
}

var errCrash = errors.New("the power went")

func TestRemoveCutAtEachStepLeavesWhatARerunFinishes(t *testing.T) {
	t.Parallel()
	all := []string{EnsureLockFile, "keys", "keys/backup", "keys/backup.pub", OwnerLockFile, "out", StateFile}
	tests := []struct {
		name     string
		cut      removeStep
		swapLink bool
		left     []string
	}{
		{"a crash before anything is removed", removeRest, false, all},
		{"a crash once everything but the state and the locks is removed", removeState, false, []string{EnsureLockFile, OwnerLockFile, StateFile}},
		{"a crash once the state is removed", removeLast, false, []string{EnsureLockFile, OwnerLockFile}},
		{"no crash", -1, false, nil},
		{"a link in the directory's place", -1, true, all},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			dir := filepath.Join(parent, "owner-retired-20261123T110800Z")
			outside := filepath.Join(parent, "outside")
			for _, f := range []string{filepath.Join(dir, StateFile), filepath.Join(dir, "keys", "backup"), filepath.Join(dir, "keys", "backup.pub"), outside} {
				if err := WriteFile(f, []byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(outside, filepath.Join(dir, "out")); err != nil {
				t.Fatal(err)
			}
			remove := func(cut removeStep) error {
				mode, err := LockMode(Paths{ModeLock: filepath.Join(parent, "mode.lock")})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = mode.Release() }()
				l, err := mode.LockRetired(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = l.Release() }()
				if tc.swapLink {
					moved := dir + ".real"
					if err := os.Rename(dir, moved); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(moved, dir); err != nil {
						t.Fatal(err)
					}
					dir = moved
				}
				l.cut = func(step removeStep) error {
					if step == cut {
						return errCrash
					}
					return nil
				}
				return l.Remove()
			}
			err := remove(tc.cut)
			switch {
			case tc.swapLink && !errors.Is(err, ErrNotPrivateDir):
				t.Fatalf("Remove through a link = %v, want the refusal of a directory that is not private", err)
			case !tc.swapLink && (tc.cut >= 0) != errors.Is(err, errCrash):
				t.Fatalf("Remove = %v, want the crash only where one was put", err)
			}
			if got := tree(t, dir); !slices.Equal(got, tc.left) {
				t.Errorf("after the first run the directory holds %v, want %v", got, tc.left)
			}
			if _, err := os.Stat(outside); err != nil {
				t.Errorf("the file that a link in the directory names: %v, want it kept", err)
			}
			if tc.swapLink {
				return
			}
			if err := remove(-1); err != nil {
				t.Fatalf("the rerun = %v, want the directory removed", err)
			}
			if got := tree(t, dir); got != nil {
				t.Errorf("after the rerun the directory holds %v, want no directory", got)
			}
		})
	}
}

func tree(t *testing.T, dir string) []string {
	t.Helper()
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	names := []string{}
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err == nil && path != dir {
			rel, _ := filepath.Rel(dir, path)
			names = append(names, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}
