package cahost

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/daemon"
)

func TestAnUninstallWhileApplyHoldsItsLockRunsOnlyAsApplysOwnChild(t *testing.T) {
	for _, row := range []struct {
		name    string
		held    ApplyLock
		want    error
		removed bool
	}{
		{"over ssh while apply runs", TakeApplyLock, ErrApplyRuns, false},
		{"as apply's own child", ApplyHoldsLock, nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newCheckWorld(t)
			w.running()
			must(t, os.MkdirAll(filepath.Dir(w.l.Record), 0o700))
			must(t, os.WriteFile(w.l.Record, []byte("{}"), 0o600))
			lock, err := daemon.TakeLock(filepath.Join(filepath.Dir(w.l.Record), applyLockName))
			must(t, err)
			defer func() { _ = lock.Close() }()
			if err := Uninstall(t.Context(), w.target(), row.held); !errors.Is(err, row.want) {
				t.Fatalf("Uninstall = %v, want %v", err, row.want)
			}
			for _, p := range []string{w.l.CAKeyFile(), w.l.Record} {
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) != row.removed {
					t.Errorf("after the uninstall, %s is removed: %v; want %v", p, err, row.removed)
				}
			}
		})
	}
}

func TestUninstallStopsTheUnitFirstAndARerunFinishesWhatAFailureLeft(t *testing.T) {
	for _, row := range []struct {
		name     string
		fail     string
		keysStay bool
	}{
		{"the stop fails", "systemctl disable", true},
		{"userdel fails", "userdel", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newCheckWorld(t)
			w.running()
			must(t, os.MkdirAll(filepath.Dir(w.l.Record), 0o700))
			must(t, os.WriteFile(w.l.Record, []byte("{}"), 0o600))
			must(t, os.MkdirAll(w.l.LegacyStateDir, 0o700))
			must(t, os.WriteFile(filepath.Join(w.l.LegacyStateDir, calayout.CAKeyName), []byte("key"), 0o600))
			w.calls = nil
			w.fail[row.fail] = errBoom
			if err := Uninstall(t.Context(), w.target(), TakeApplyLock); !errors.Is(err, errBoom) {
				t.Fatalf("Uninstall = %v, want the injected failure", err)
			}
			if _, err := os.Stat(w.l.CAKeyFile()); (err == nil) != row.keysStay {
				t.Errorf("after the failure, the CA key's file exists: %v; want %v", err == nil, row.keysStay)
			}
			if _, err := os.Stat(w.l.Record); (err == nil) != row.keysStay {
				t.Errorf("after the failure, apply's record of the pair exists: %v; want %v, as the keys", err == nil, row.keysStay)
			}
			delete(w.fail, row.fail)
			if err := Uninstall(t.Context(), w.target(), TakeApplyLock); err != nil {
				t.Fatalf("the second Uninstall: %v", err)
			}
			if _, err := w.l.Lookup(User); !errors.Is(err, calayout.ErrNoAccount) {
				t.Errorf("the CA user is still there: %v", err)
			}
			if _, err := os.Stat(w.l.Record); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("apply's record of the deleted pair is still there: %v", err)
			}
			if _, err := os.Stat(w.l.LegacyStateDir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the old layout's directory with its key is still there: %v", err)
			}
			if installed, err := Installed(w.target()); installed || err != nil || w.presence() != "" {
				t.Errorf("the layout still holds %q (Installed %v, %v)", w.presence(), installed, err)
			}
			if _, err := os.Stat(w.l.UnitFile()); err != nil {
				t.Errorf("the unit that the release installed is gone: %v", err)
			}
		})
	}
}

func TestUninstallOnAReadOnlyOldLayoutPassesOnlyWhenItsDirectoryIsGone(t *testing.T) {
	for _, row := range []struct {
		name   string
		legacy bool
		want   error
	}{
		{"no old layout", false, nil},
		{"an old layout's key", true, syscall.EROFS},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newCheckWorld(t)
			w.running()
			if row.legacy {
				must(t, os.MkdirAll(w.l.LegacyStateDir, 0o700))
				must(t, os.WriteFile(filepath.Join(w.l.LegacyStateDir, calayout.CAKeyName), []byte("key"), 0o600))
			}
			readOnly := w.l.LegacyStateDir
			t.Cleanup(func() { removeTree = os.RemoveAll })
			removeTree = func(dir string) error {
				if dir == readOnly {
					return &os.PathError{Op: "unlinkat", Path: dir, Err: syscall.EROFS}
				}
				return os.RemoveAll(dir)
			}
			if err := Uninstall(t.Context(), w.target(), TakeApplyLock); !errors.Is(err, row.want) {
				t.Fatalf("Uninstall = %v, want %v", err, row.want)
			}
		})
	}
}

func TestUninstallRemovesNothingWhenTheStateDirectoryIsALink(t *testing.T) {
	w := newCheckWorld(t)
	w.running()
	kept := w.l.StateDir + ".kept"
	must(t, os.Rename(w.l.StateDir, kept))
	must(t, os.Symlink(kept, w.l.StateDir))
	w.calls = nil
	if err := Uninstall(t.Context(), w.target(), TakeApplyLock); err == nil || !strings.Contains(err.Error(), w.l.StateDir) {
		t.Errorf("Uninstall = %v, want a refusal that names %s", err, w.l.StateDir)
	}
	if _, err := os.Stat(filepath.Join(kept, calayout.CAKeyName)); err != nil || len(w.calls) != 0 {
		t.Errorf("the refusal left the CA key as %v and ran %v", err, w.calls)
	}
}

func TestUninstallRemovesNothingWhenTheAccountIsNotAServiceAccount(t *testing.T) {
	w := newCheckWorld(t)
	w.running()
	w.write(w.l.Passwd, "root:x:0:0:root:/root:/bin/bash\n"+fmtAccount(w.uid, w.gid, "/bin/bash"), 0o644)
	w.calls = nil
	if err := Uninstall(t.Context(), w.target(), TakeApplyLock); !errors.Is(err, ErrUserTaken) {
		t.Errorf("Uninstall = %v, want ErrUserTaken", err)
	}
	if len(w.calls) != 0 || w.presence() != "state config" {
		t.Errorf("the refusal ran %v and left the layout %q", w.calls, w.presence())
	}
}
