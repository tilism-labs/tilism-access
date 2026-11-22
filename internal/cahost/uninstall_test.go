package cahost

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
)

func TestUninstallStopsTheUnitFirstAndARerunFinishesWhatAFailureLeft(t *testing.T) {
	for _, row := range []struct {
		name      string
		fail      string
		keysStay  bool
		unitStays bool
	}{
		{"the stop fails", "systemctl disable", true, true},
		{"the reload fails", "systemctl daemon-reload", true, false},
		{"userdel fails", "userdel", false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			if _, err := w.install(cacmd.CustodyFile); err != nil {
				t.Fatal(err)
			}
			w.calls = nil
			w.fail[row.fail] = errBoom
			if err := Uninstall(t.Context(), w.target()); !errors.Is(err, errBoom) {
				t.Fatalf("Uninstall = %v, want the injected failure", err)
			}
			if _, err := os.Stat(w.l.CAKeyFile()); (err == nil) != row.keysStay {
				t.Errorf("after the failure, the CA key's file exists: %v; want %v", err == nil, row.keysStay)
			}
			if _, err := os.Stat(w.l.UnitFile()); (err == nil) != row.unitStays {
				t.Errorf("after the failure, the unit's file exists: %v; want %v", err == nil, row.unitStays)
			}
			delete(w.fail, row.fail)
			if err := Uninstall(t.Context(), w.target()); err != nil {
				t.Fatalf("the second Uninstall: %v", err)
			}
			if _, err := w.l.Lookup(User); !errors.Is(err, calayout.ErrNoAccount) {
				t.Errorf("the CA user is still there: %v", err)
			}
			if installed, err := Installed(w.target()); installed || err != nil || w.presence() != "" {
				t.Errorf("the layout still holds %q (Installed %v, %v)", w.presence(), installed, err)
			}
		})
	}
}

func TestUninstallRemovesNothingWhenTheStateDirectoryIsALink(t *testing.T) {
	w := newT0World(t)
	if _, err := w.install(cacmd.CustodyFile); err != nil {
		t.Fatal(err)
	}
	kept := w.l.StateDir + ".kept"
	must(t, os.Rename(w.l.StateDir, kept))
	must(t, os.Symlink(kept, w.l.StateDir))
	w.calls = nil
	if err := Uninstall(t.Context(), w.target()); err == nil || !strings.Contains(err.Error(), w.l.StateDir) {
		t.Errorf("Uninstall = %v, want a refusal that names %s", err, w.l.StateDir)
	}
	if _, err := os.Stat(filepath.Join(kept, calayout.CAKeyName)); err != nil || len(w.calls) != 0 {
		t.Errorf("the refusal left the CA key as %v and ran %v", err, w.calls)
	}
}

func TestUninstallRemovesNothingWhenTheAccountIsNotAServiceAccount(t *testing.T) {
	w := newT0World(t)
	if _, err := w.install(cacmd.CustodyFile); err != nil {
		t.Fatal(err)
	}
	w.write(w.l.Passwd, "root:x:0:0:root:/root:/bin/bash\n"+fmtAccount(w.uid, w.gid, "/bin/bash"), 0o644)
	w.calls = nil
	if err := Uninstall(t.Context(), w.target()); !errors.Is(err, ErrUserTaken) {
		t.Errorf("Uninstall = %v, want ErrUserTaken", err)
	}
	if len(w.calls) != 0 || w.presence() != "state config unit" {
		t.Errorf("the refusal ran %v and left the layout %q", w.calls, w.presence())
	}
}
