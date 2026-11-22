package approver

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenTrustedRefusesAPathThatItsOwnerDoesNotAloneControl(t *testing.T) {
	file := func(mode os.FileMode) func(*testing.T, string) (string, int) {
		return func(t *testing.T, dir string) (string, int) {
			t.Helper()
			path := filepath.Join(dir, "entry")
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			return path, os.Getuid()
		}
	}
	directory := func(mode os.FileMode) func(*testing.T, string) (string, int) {
		return func(t *testing.T, dir string) (string, int) {
			t.Helper()
			path := filepath.Join(dir, "entry")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			return path, os.Getuid()
		}
	}
	ownedByAnother := func(build func(*testing.T, string) (string, int)) func(*testing.T, string) (string, int) {
		return func(t *testing.T, dir string) (string, int) {
			t.Helper()
			path, uid := build(t, dir)
			if uid != 0 {
				return path, uid + 1
			}
			if err := os.Chown(path, 4242, -1); err != nil {
				t.Fatal(err)
			}
			return path, uid
		}
	}
	link := func(target func(*testing.T, string) (string, int)) func(*testing.T, string) (string, int) {
		return func(t *testing.T, dir string) (string, int) {
			t.Helper()
			path, uid := target(t, dir)
			l := filepath.Join(dir, "link")
			if err := os.Symlink(path, l); err != nil {
				t.Fatal(err)
			}
			return l, uid
		}
	}
	pipe := func(t *testing.T, dir string) (string, int) {
		t.Helper()
		path := filepath.Join(dir, "pipe")
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		return path, os.Getuid()
	}
	for _, row := range []struct {
		name  string
		trust trust
		build func(*testing.T, string) (path string, uid int)
		ok    bool
	}{
		{"a key file at 0600", keyTrust, file(0o600), true},
		{"a key file at 0400", keyTrust, file(0o400), true},
		{"a key file that the group may read", keyTrust, file(0o640), false},
		{"a key file that others may read", keyTrust, file(0o604), false},
		{"a key file of another user", keyTrust, ownedByAnother(file(0o600)), false},
		{"a link to a key file at 0600", keyTrust, link(file(0o600)), false},
		{"a directory for a key file", keyTrust, directory(0o700), false},
		{"a named pipe for a key file", keyTrust, pipe, false},

		{"a config file that anyone may read", configTrust, file(0o644), true},
		{"a config file that the group may write", configTrust, file(0o620), false},
		{"a config file of another user", configTrust, ownedByAnother(file(0o600)), false},

		{"a state directory at 0700", stateTrust, directory(0o700), true},
		{"a state directory that the group may read", stateTrust, directory(0o750), false},
		{"a state directory that others may read", stateTrust, directory(0o705), false},
		{"a state directory that the group may write", stateTrust, directory(0o770), false},
		{"a state directory that others may write", stateTrust, directory(0o707), false},
		{"a state directory of another user", stateTrust, ownedByAnother(directory(0o700)), false},
		{"a link to a state directory", stateTrust, link(directory(0o700)), false},
		{"a file for a state directory", stateTrust, file(0o600), false},

		{"a token file that anyone may read", tokenFileTrust, file(0o644), true},
		{"a token file that the group may write", tokenFileTrust, file(0o620), false},
		{"a token file of another user", tokenFileTrust, ownedByAnother(file(0o600)), false},
		{"a link to a token file", tokenFileTrust, link(file(0o600)), false},
		{"a directory for a token file", tokenFileTrust, directory(0o700), false},
		{"a named pipe for a token file", tokenFileTrust, pipe, false},

		{"a token directory at 0755", tokenDirTrust, directory(0o755), true},
		{"a token directory that others may write", tokenDirTrust, directory(0o757), false},
		{"a token directory of another user", tokenDirTrust, ownedByAnother(directory(0o700)), false},
	} {
		for _, how := range []struct {
			name string
			open func(path string, uid int) (*os.File, error)
		}{
			{"by path", func(path string, uid int) (*os.File, error) {
				return openTrustedAt(unix.AT_FDCWD, path, row.trust, uid)
			}},
			{"in its directory", func(path string, uid int) (*os.File, error) {
				parent, err := os.Open(filepath.Dir(path))
				if err != nil {
					return nil, err
				}
				defer func() { _ = parent.Close() }()
				return openTrustedAt(int(parent.Fd()), filepath.Base(path), row.trust, uid)
			}},
		} {
			t.Run(row.name+", "+how.name, func(t *testing.T) {
				path, uid := row.build(t, t.TempDir())
				// A named pipe has no writer, so a guard that opened it without O_NONBLOCK would wait for 1 for good.
				type result struct {
					f   *os.File
					err error
				}
				done := make(chan result, 1)
				go func() {
					f, err := how.open(path, uid)
					done <- result{f, err}
				}()
				select {
				case got := <-done:
					if got.f != nil {
						_ = got.f.Close()
					}
					if (got.err == nil) != row.ok || (got.err != nil && !errors.Is(got.err, ErrUntrusted)) {
						t.Errorf("openTrustedAt = %v; want ok = %v, and ErrUntrusted otherwise", got.err, row.ok)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the open of the path waited for a writer")
				}
			})
		}
	}
}

type ownedByRoot struct{ os.FileInfo }

func (ownedByRoot) Sys() any { return &syscall.Stat_t{Uid: 0} }

func TestFaultLetsRootOwnWhatItIsToldItMayAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "entry")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		trust trust
		fi    os.FileInfo
		ok    bool
	}{{keyTrust, fileInfo, false}, {stateTrust, dirInfo, false}, {configTrust, fileInfo, true}, {tokenFileTrust, fileInfo, true}, {tokenDirTrust, dirInfo, true}} {
		if fault := row.trust.fault(ownedByRoot{row.fi}, os.Getuid()+1); (fault == "") != row.ok {
			t.Errorf("%s: fault of an entry of root's, for another user, = %q; want ok = %v", row.trust.name, fault, row.ok)
		}
	}
}
