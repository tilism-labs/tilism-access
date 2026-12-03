package sshconfig

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type world struct {
	home, state string
	in          OfferInput
	out         bytes.Buffer
	asked       []string
	yes         bool
}

func newWorld(t *testing.T) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{home: filepath.Join(root, "home"), state: filepath.Join(root, "state")}
	for _, dir := range []string{w.home, w.state} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w.in = OfferInput{Home: w.home, EnvHome: w.home, State: w.state, Uid: os.Getuid(), Terminal: true, Out: &w.out,
		Ask: func(q string) (bool, error) { w.asked = append(w.asked, q); return w.yes, nil }}
	return w
}

func (w *world) offer(t *testing.T) (Result, error) {
	t.Helper()
	return Offer(t.Context(), w.in)
}

func (w *world) sshDir() string { return filepath.Join(w.home, ".ssh") }
func (w *world) config() string { return filepath.Join(w.sshDir(), "config") }
func (w *world) backup() string { return w.config() + ".tilism-backup" }

func (w *world) lines() string {
	l := IncludeLines(ConfigPath(w.state))
	return l[0] + "\n" + l[1] + "\n"
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		desc := fi.Mode().String()
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			desc += " -> " + target
		case fi.Mode().IsRegular():
			desc += " " + read(t, p)
		}
		got[p] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func equalTrees(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestOfferAddsTheLinesAtTheTopAndKeepsTheOldFileAsItWas(t *testing.T) {
	tests := []struct {
		name   string
		old    func(path string) string
		mode   os.FileMode
		result Result
		asked  int
	}{
		{
			// The owner's CRLF line ends, mode and missing final newline must survive.
			name:   "an Include that an option stands in front of",
			old:    func(path string) string { return "ServerAliveInterval 5\r\nInclude " + path + "\r\nHost a\r\n  User b" },
			mode:   0o644,
			result: ResultAdded,
			asked:  1,
		},
		{name: "no file and no ~/.ssh", mode: 0o600, result: ResultAdded, asked: 1},
		{
			name:   "an Include that is the first line already",
			old:    func(path string) string { return "Include " + path + "\nHost a\n" },
			mode:   0o640,
			result: ResultPresent,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.yes = true
			old, want := "", w.lines()
			if tc.old != nil {
				old = tc.old(ConfigPath(w.state))
				write(t, w.config(), old, tc.mode)
				want += old
			}
			if tc.result == ResultPresent {
				want = old
			}
			got, err := w.offer(t)
			if err != nil || got != tc.result {
				t.Fatalf("Offer = %v, %v; want %v", got, err, tc.result)
			}
			if len(w.asked) != tc.asked {
				t.Errorf("the owner was asked %d times, want %d", len(w.asked), tc.asked)
			}
			if now := read(t, w.config()); now != want {
				t.Errorf("the config is now %q, want %q", now, want)
			}
			if got := perm(t, w.config()); got != tc.mode {
				t.Errorf("the config has mode %v, want %v", got, tc.mode)
			}
			_, berr := os.Lstat(w.backup())
			wantBackup := tc.old != nil && tc.result == ResultAdded
			if (berr == nil) != wantBackup {
				t.Errorf("backup present = %v, want %v", berr == nil, wantBackup)
			}
			if wantBackup {
				if got := perm(t, w.backup()); got != 0o600 || read(t, w.backup()) != old {
					t.Errorf("the backup has mode %v and %q, want a 0600 copy of %q", got, read(t, w.backup()), old)
				}
			}
			if tc.old == nil {
				if got := perm(t, w.sshDir()); got != 0o700 {
					t.Errorf("a ~/.ssh that Tilism Access made has mode %v, want 0700", got)
				}
			}
		})
	}
}

func TestOfferLeavesAFileItMustNotEditAsItWas(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, w *world, elsewhere string)
	}{
		{"a symlinked ~/.ssh/config", func(t *testing.T, w *world, elsewhere string) {
			write(t, filepath.Join(elsewhere, "dotfiles", "config"), "Host x\n", 0o600)
			mustMkdir(t, w.sshDir())
			mustSymlink(t, filepath.Join(elsewhere, "dotfiles", "config"), w.config())
		}},
		{"a dangling symlinked ~/.ssh/config", func(t *testing.T, w *world, elsewhere string) {
			mustMkdir(t, w.sshDir())
			mustSymlink(t, filepath.Join(elsewhere, "missing"), w.config())
		}},
		{"a directory in place of ~/.ssh/config", func(t *testing.T, w *world, _ string) {
			mustMkdir(t, w.config())
		}},
		{"a symlinked ~/.ssh", func(t *testing.T, w *world, elsewhere string) {
			write(t, filepath.Join(elsewhere, "dotssh", "config"), "Host x\n", 0o600)
			mustSymlink(t, filepath.Join(elsewhere, "dotssh"), w.sshDir())
		}},
		{"a file in place of ~/.ssh", func(t *testing.T, w *world, _ string) {
			write(t, w.sshDir(), "not a directory", 0o600)
		}},
		{"a ~/.ssh that another user owns", func(t *testing.T, w *world, _ string) {
			write(t, w.config(), "Host x\n", 0o600)
			w.in.Uid = os.Getuid() + 1
		}},
		{"a ~/.ssh/config that another user owns, in a ~/.ssh that the user owns", func(t *testing.T, w *world, _ string) {
			write(t, w.config(), "Host x\n", 0o600)
			w.in.lstat = func(name string) (os.FileInfo, error) {
				fi, err := os.Lstat(name)
				if err == nil && name == w.config() {
					fi = foreignFile{fi}
				}
				return fi, err
			}
		}},
		{"a ~/.ssh that the user can't write", func(t *testing.T, w *world, _ string) {
			write(t, w.config(), "Host x\n", 0o600)
			if err := os.Chmod(w.sshDir(), 0o500); err != nil { //nolint:gosec // G302: a directory that the row makes read-only on purpose
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(w.sshDir(), 0o700) }) //nolint:gosec // G302: a directory, which needs its search bit back so that the temporary tree can be removed
		}},
		{"a home that differs from the environment HOME", func(t *testing.T, w *world, elsewhere string) {
			write(t, w.config(), "Host x\n", 0o600)
			w.in.EnvHome = filepath.Join(elsewhere, "other-home")
		}},
		{"a file over 1 MiB", func(t *testing.T, w *world, _ string) {
			write(t, w.config(), "#"+strings.Repeat("x", 1<<20), 0o600)
		}},
		{"no terminal to ask in", func(t *testing.T, w *world, _ string) {
			write(t, w.config(), "Host x\n", 0o600)
			w.in.Terminal = false
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.yes = true
			elsewhere := t.TempDir()
			tc.setup(t, w, elsewhere)
			before := [3]map[string]string{tree(t, w.home), tree(t, w.state), tree(t, elsewhere)}
			got, err := w.offer(t)
			if err != nil || got != ResultManual {
				t.Fatalf("Offer = %v, %v; want %v", got, err, ResultManual)
			}
			after := [3]map[string]string{tree(t, w.home), tree(t, w.state), tree(t, elsewhere)}
			for i, name := range []string{"the home", "the state directory", "the place a link points to"} {
				if !equalTrees(before[i], after[i]) {
					t.Errorf("%s changed:\nbefore %v\nafter  %v", name, before[i], after[i])
				}
			}
			if len(w.asked) != 0 {
				t.Errorf("the owner was asked %q, want no question", w.asked)
			}
			for _, line := range strings.Split(strings.TrimSuffix(w.lines(), "\n"), "\n") {
				if !strings.Contains(w.out.String(), "\n  "+line+"\n") {
					t.Errorf("the output %q does not give the line %q to add by hand", w.out.String(), line)
				}
			}
		})
	}
}

const foreignUID = 4_000_000_000

// foreignFile is a file as the offer sees it when another user owns it, which a test can't make with chown.
type foreignFile struct{ os.FileInfo }

func (foreignFile) Sys() any { return &syscall.Stat_t{Uid: foreignUID} }

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestOfferRemembersANo(t *testing.T) {
	w := newWorld(t)
	write(t, w.config(), "Host x\n", 0o600)
	for i := range 2 {
		got, err := w.offer(t)
		if err != nil || got != ResultDeclined {
			t.Fatalf("offer %d = %v, %v; want %v", i+1, got, err, ResultDeclined)
		}
	}
	if len(w.asked) != 1 {
		t.Errorf("the owner was asked %d times over 2 offers, want 1", len(w.asked))
	}
	declined := filepath.Join(w.state, "ssh", "include-declined")
	if fi, err := os.Stat(declined); err != nil || fi.Size() != 0 {
		t.Errorf("the record of the no is %v, %v; want an empty file", fi, err)
	}
	if got := read(t, w.config()); got != "Host x\n" {
		t.Errorf("a no changed the config to %q", got)
	}
}

func TestOfferWhoseBackupFailsChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.yes = true
	write(t, w.config(), "Host x\n", 0o600)
	mustMkdir(t, w.backup())
	before := tree(t, w.home)
	got, err := w.offer(t)
	if err == nil || got == ResultAdded {
		t.Fatalf("Offer = %v, %v; want an error and no %v", got, err, ResultAdded)
	}
	if after := tree(t, w.home); !equalTrees(before, after) {
		t.Errorf("a failed backup changed the home:\nbefore %v\nafter  %v", before, after)
	}
	if !strings.Contains(w.out.String(), "Include") {
		t.Errorf("the output %q does not give the lines to add by hand", w.out.String())
	}
}

func TestOfferWhoseWriteFailsAfterTheBackupAddsNothing(t *testing.T) {
	w := newWorld(t)
	w.yes = true
	const old = "Host x\r\n  User a"
	write(t, w.config(), old, 0o644)
	errWrite := errors.New("the disk is full")
	w.in.write = func(string, []byte, os.FileMode) error { return errWrite }
	got, err := w.offer(t)
	if !errors.Is(err, errWrite) || got == ResultAdded {
		t.Fatalf("Offer = %v, %v; want %v and no %v", got, err, errWrite, ResultAdded)
	}
	if now := read(t, w.config()); now != old {
		t.Errorf("the config is now %q, want %q", now, old)
	}
	if backup := read(t, w.backup()); backup != old {
		t.Errorf("the backup is %q, want a copy of %q", backup, old)
	}
	if !strings.Contains(w.out.String(), "Include") {
		t.Errorf("the output %q does not give the lines to add by hand", w.out.String())
	}
}

func TestOfferThatCannotReadTheConfigStillGivesTheOwnerTheLines(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 0o000")
	}
	w := newWorld(t)
	w.yes = true
	write(t, w.config(), "Host x\n", 0o000)
	got, err := w.offer(t)
	if err == nil || got == ResultAdded {
		t.Fatalf("Offer = %v, %v; want an error and no %v", got, err, ResultAdded)
	}
	if !strings.Contains(w.out.String(), "\n  "+strings.SplitN(w.lines(), "\n", 2)[0]+"\n") {
		t.Errorf("the output %q does not give the lines to add by hand", w.out.String())
	}
}

func TestOfferRefusesAConfigPathThatSSHWouldExpand(t *testing.T) {
	w := newWorld(t)
	w.in.State = filepath.Join(w.state, "100%")
	got, err := w.offer(t)
	if !errors.Is(err, ErrUnsafePath) || got == ResultAdded || len(w.asked) != 0 {
		t.Errorf("Offer = %v, %v after asking %q; want ErrUnsafePath and no question", got, err, w.asked)
	}
	if _, err := os.Lstat(w.sshDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("~/.ssh exists after a refused path: %v", err)
	}
}
