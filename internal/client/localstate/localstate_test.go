package localstate

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func envOf(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestResolveFindsTheConfigBaseAndLetsFlagsAndEnvironmentOverrideTheDirectories(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		env   map[string]string
		flags [2]string
		want  Paths
		err   error
	}{
		{"XDG_CONFIG_HOME names the base", map[string]string{"XDG_CONFIG_HOME": "/x/cfg", "HOME": "/h"}, [2]string{},
			Paths{Mode: "/x/cfg/tlmaccess/mode", ModeLock: "/x/cfg/tlmaccess/mode.lock", Owner: "/x/cfg/tlmaccess/owner", Agent: "/x/cfg/tlmaccess-agent"}, nil},
		{"HOME gives .config when XDG_CONFIG_HOME is unset", map[string]string{"HOME": "/h"}, [2]string{},
			Paths{Mode: "/h/.config/tlmaccess/mode", ModeLock: "/h/.config/tlmaccess/mode.lock", Owner: "/h/.config/tlmaccess/owner", Agent: "/h/.config/tlmaccess-agent"}, nil},
		{"a relative XDG_CONFIG_HOME is ignored", map[string]string{"XDG_CONFIG_HOME": "cfg", "HOME": "/h"}, [2]string{},
			Paths{Mode: "/h/.config/tlmaccess/mode", ModeLock: "/h/.config/tlmaccess/mode.lock", Owner: "/h/.config/tlmaccess/owner", Agent: "/h/.config/tlmaccess-agent"}, nil},
		{"the environment overrides the default directories", map[string]string{"HOME": "/h", "TLMACCESS_STATE": "/s", "TLMACCESS_AGENT_DIR": "/a"}, [2]string{},
			Paths{Mode: "/h/.config/tlmaccess/mode", ModeLock: "/h/.config/tlmaccess/mode.lock", Owner: "/s", Agent: "/a"}, nil},
		{"a flag beats the environment", map[string]string{"HOME": "/h", "TLMACCESS_STATE": "/s", "TLMACCESS_AGENT_DIR": "/a"}, [2]string{"/fs", "/fa"},
			Paths{Mode: "/h/.config/tlmaccess/mode", ModeLock: "/h/.config/tlmaccess/mode.lock", Owner: "/fs", Agent: "/fa"}, nil},
		{"a relative directory is made absolute, because state.json records paths below it", map[string]string{"HOME": "/h"}, [2]string{"rel/state", "rel/agent"},
			Paths{Mode: "/h/.config/tlmaccess/mode", ModeLock: "/h/.config/tlmaccess/mode.lock", Owner: filepath.Join(wd, "rel/state"), Agent: filepath.Join(wd, "rel/agent")}, nil},
		{"the agent directory of the owner state directory is refused", map[string]string{"HOME": "/h", "TLMACCESS_STATE": "/d", "TLMACCESS_AGENT_DIR": "/d/"}, [2]string{}, Paths{}, ErrSameDirectory},
		{"a flag that names the owner directory of the environment is refused", map[string]string{"HOME": "/h", "TLMACCESS_STATE": "/d"}, [2]string{"", "/d"}, Paths{}, ErrSameDirectory},
		{"no HOME and no XDG_CONFIG_HOME is refused", map[string]string{}, [2]string{}, Paths{}, ErrNoConfigDir},
		{"a relative HOME is refused", map[string]string{"HOME": "h"}, [2]string{}, Paths{}, ErrNoConfigDir},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Resolve(envOf(tc.env), tc.flags[0], tc.flags[1])
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Errorf("Resolve = %+v, %v; want %+v, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestResolveRefusesAnAgentDirectoryThatALinkMakesTheOwnerDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owner, other := filepath.Join(root, "owner"), filepath.Join(root, "other")
	for _, dir := range []string{owner, other} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{"to-owner": owner, "to-other": other, "to-root": root}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name         string
		owner, agent string
		err          error
	}{
		{"a link to the owner directory", owner, filepath.Join(root, "to-owner"), ErrSameDirectory},
		{"a directory that is not made yet below a link to its parent", filepath.Join(root, "not-made"), filepath.Join(root, "to-root", "not-made"), ErrSameDirectory},
		{"a directory that is not made yet below a link, beside another that is not made", filepath.Join(root, "not-made"), filepath.Join(root, "to-root", "also-not-made"), nil},
		{"a link to another directory", owner, filepath.Join(root, "to-other"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Resolve(envOf(map[string]string{"HOME": "/h"}), tc.owner, tc.agent); !errors.Is(err, tc.err) {
				t.Errorf("Resolve = %v, want %v", err, tc.err)
			}
		})
	}
}

func TestWriteFileReplacesAtomicallyAndLeavesOwnerOnlyFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "mode")
	for _, data := range []string{"one", "two"} {
		if err := WriteFile(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data { //nolint:gosec // G304: a file in the test's own temporary directory
			t.Fatalf("read after writing %q: %q, %v", data, got, err)
		}
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v, %v; want %v", filepath.Base(p), fi, err, want)
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("the directory holds %d entries after 2 writes, want only the file", len(entries))
	}
}

func TestWriteFileModeGivesTheFileTheModeAskedForWhateverTheUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	for _, mode := range []os.FileMode{0o644, 0o640, 0o400} {
		if err := WriteFileMode(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("after WriteFileMode(%v) the file has mode %v", mode, fi.Mode().Perm())
		}
	}
}

func TestWriteFileThatFailsLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mode")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("x")); err == nil {
		t.Fatal("WriteFile over a directory succeeded")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the directory holds %d entries after a failed write, want only the old one", len(entries))
	}
}

func TestIsTempRecognisesTheNameWriteFileGivesItsTemporaryFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), tempPattern("mode"))
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(f.Name())
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !IsTemp(name) || IsTemp("mode") || IsTemp("0123456789abcdef0123456789abcdef") {
		t.Errorf("IsTemp(%q) = %v, IsTemp(\"mode\") = %v; want true and false", name, IsTemp(name), IsTemp("mode"))
	}
}

func TestReadFileReturnsAFileAtItsCapAndRefusesOneOverIt(t *testing.T) {
	const limit = 8
	for _, row := range []struct {
		name    string
		content []byte
		want    error
	}{
		{"a file at the cap", []byte("12345678"), nil},
		{"a file 1 byte over the cap", []byte("123456789"), ErrTooLarge},
		{"no file", nil, fs.ErrNotExist},
	} {
		t.Run(row.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file")
			if row.content != nil {
				if err := os.WriteFile(path, row.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := ReadFile(path, limit)
			if !errors.Is(err, row.want) || (err == nil && !bytes.Equal(got, row.content)) {
				t.Errorf("ReadFile = %q, %v; want %q and error %v", got, err, row.content, row.want)
			}
		})
	}
}

func TestReadRegularFileInRefusesANameThatIsNoRegularFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if _, err := ReadRegularFileIn(root, "sub", 8); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadRegularFileIn of a directory = %v, want %v", err, ErrNotRegular)
	}
}

func TestOwnerStateIsPresentOnlyWhenItsFileIs(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  bool
	}{
		{"nothing there", nil, false},
		{"the lock and the mode file are not owner state", []string{"lock", "mode", "mode.lock"}, false},
		{"state.json is", []string{StateFile}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := OwnerStatePresent(dir); err != nil || got != tc.want {
				t.Errorf("OwnerStatePresent = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OwnerStatePresent(notADir); err == nil {
		t.Error("OwnerStatePresent of a path under a file reported no error")
	}
}

func TestASecondWriterIsRefusedUntilTheFirstReleases(t *testing.T) {
	p := Paths{ModeLock: filepath.Join(t.TempDir(), "tlmaccess", "mode.lock"), Owner: filepath.Join(t.TempDir(), "owner"), Agent: filepath.Join(t.TempDir(), "agent")}
	first, err := LockMode(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockMode(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("second LockMode = %v, want ErrBusy", err)
	}
	agent, err := first.LockAgent(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.LockAgent(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("second LockAgent = %v, want ErrBusy", err)
	}
	if _, err := TryAgent(p.Agent); !errors.Is(err, ErrBusy) {
		t.Fatalf("TryAgent while LockAgent holds the lock = %v, want ErrBusy", err)
	}
	owner, err := first.LockOwner(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.LockOwner(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("second LockOwner = %v, want ErrBusy", err)
	}
	ensure, err := owner.LockEnsure(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.LockEnsure(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("second LockEnsure = %v, want ErrBusy", err)
	}
	if err := errors.Join(ensure.Release(), owner.Release(), agent.Release(), first.Release()); err != nil {
		t.Fatal(err)
	}
	again, err := LockMode(p)
	if err != nil {
		t.Fatalf("LockMode after release: %v", err)
	}
	_ = again.Release()
}

func TestReleaseEndsTheLockWhileAnotherDescriptorSharesTheFile(t *testing.T) {
	p := Paths{ModeLock: filepath.Join(t.TempDir(), "mode.lock")}
	held, err := LockMode(p)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := unix.Dup(int(held.f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dup) }()
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := LockMode(p)
	if err != nil {
		t.Fatalf("LockMode after Release, with a copy of the descriptor still open = %v, want the lock", err)
	}
	_ = again.Release()
}

func TestTheLoginCertificateLockIsOneLockWhoeverTakesIt(t *testing.T) {
	p := Paths{ModeLock: filepath.Join(t.TempDir(), "tlmaccess", "mode.lock"), Owner: t.TempDir()}
	held, err := TryEnsure(p.Owner)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := LockMode(p)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := mode.LockOwner(p)
	if err != nil {
		t.Fatalf("TryEnsure took the owner lock too: %v", err)
	}
	if _, err := owner.LockEnsure(p); !errors.Is(err, ErrBusy) {
		t.Errorf("LockEnsure while TryEnsure holds the lock = %v, want ErrBusy", err)
	}
	if _, err := TryEnsure(p.Owner); !errors.Is(err, ErrBusy) {
		t.Errorf("a second TryEnsure = %v, want ErrBusy", err)
	}
	if err := errors.Join(held.Release(), owner.Release(), mode.Release()); err != nil {
		t.Fatal(err)
	}
	if again, err := TryEnsure(p.Owner); err != nil {
		t.Errorf("TryEnsure after release: %v", err)
	} else {
		_ = again.Release()
	}
}

func TestWaitEnsureMakesNoOwnerStateDirectoryThatIsGone(t *testing.T) {
	owner := filepath.Join(t.TempDir(), "owner")
	if l, err := WaitEnsure(t.Context(), owner, 10*time.Millisecond); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("WaitEnsure = %v, %v, want the directory missing", l, err)
	}
	if _, err := os.Lstat(owner); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the owner state directory after the wait: %v, want none made", err)
	}
}

func TestWaitEnsureStopsWithItsContext(t *testing.T) {
	owner := t.TempDir()
	held, err := TryEnsure(owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("the deadline ends the wait", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		l, err := WaitEnsure(ctx, owner, 10*time.Millisecond)
		if l != nil || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBusy) {
			t.Errorf("WaitEnsure = %v, %v, want no lock and the deadline", l, err)
		}
		if took := time.Since(start); took < 250*time.Millisecond || took > 2*time.Second {
			t.Errorf("WaitEnsure returned after %v, want about its 300ms deadline", took)
		}
	})
	t.Run("a poll that is not positive is refused", func(t *testing.T) {
		for _, poll := range []time.Duration{0, -time.Second} {
			if l, err := WaitEnsure(t.Context(), owner, poll); l != nil || err == nil {
				t.Errorf("WaitEnsure with a poll of %v = %v, %v, want an error", poll, l, err)
			}
		}
	})
	t.Run("the release lets it in", func(t *testing.T) {
		time.AfterFunc(100*time.Millisecond, func() { _ = held.Release() })
		l, err := WaitEnsure(t.Context(), owner, 10*time.Millisecond)
		if err != nil {
			t.Fatalf("WaitEnsure: %v", err)
		}
		_ = l.Release()
	})
}
