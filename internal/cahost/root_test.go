//go:build unix

package cahost

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

const caUID = 4242

const strangerUID = 4343

func TestRootRefusesAStateDirectoryThatAnotherUserOwns(t *testing.T) {
	citier.Require(t)
	w := newWorld(t, t.TempDir(), caUID, caUID, false)
	must(t, os.Mkdir(w.l.StateDir, 0o700))
	must(t, os.Chown(w.l.StateDir, strangerUID, strangerUID))
	_, keygenErr := w.keygen()
	uninstallErr := Uninstall(t.Context(), w.target(), TakeApplyLock)
	for name, err := range map[string]error{"Keygen": keygenErr, "Uninstall": uninstallErr} {
		if err == nil || !strings.Contains(err.Error(), w.l.StateDir) {
			t.Errorf("%s = %v; want a refusal that names %s", name, err, w.l.StateDir)
		}
	}
	if fi, err := os.Lstat(w.l.StateDir); err != nil || ownerOf(fi) != strangerUID {
		t.Errorf("the state directory is %v, %v; want it kept, and its owner's", fi, err)
	}
}

func TestRootStartWritesWhatTheCAAcceptsAndUninstallLeavesNothing(t *testing.T) {
	citier.Require(t)
	w := newWorld(t, t.TempDir(), caUID, caUID, false)
	var made []byte
	w.initial = func(Command) ([]byte, error) {
		if made != nil {
			return made, nil
		}
		var lines []string
		for _, p := range []string{w.l.CAKeyFile(), w.l.RelayKeyFile()} {
			k, err := cakey.CreateFile(p)
			if err != nil {
				return nil, err
			}
			if err := os.Chown(p, caUID, caUID); err != nil {
				return nil, err
			}
			lines = append(lines, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey()))))
		}
		made = []byte(strings.Join(lines, "\n") + "\n")
		return made, nil
	}
	w.running()
	w.checkCAAccepts(cacmd.CustodyFile)
	if err := Uninstall(t.Context(), w.target(), TakeApplyLock); err != nil {
		t.Fatal(err)
	}
	if _, err := w.l.Lookup(User); !errors.Is(err, calayout.ErrNoAccount) {
		t.Errorf("the CA user is still there: %v", err)
	}
	if installed, err := Installed(w.target()); installed || err != nil || w.presence() != "" {
		t.Errorf("the layout still holds %q (Installed %v, %v)", w.presence(), installed, err)
	}
}
