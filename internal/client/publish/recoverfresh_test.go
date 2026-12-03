package publish

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func initOwnerState(t *testing.T, a *appRecovery) []byte {
	t.Helper()
	a.savedState(t, func(s *keys.State) { s.Keys[0].Kind = policydoc.KindRecovery })
	return markDone(t, a)
}

func otherAppKeyState(t *testing.T, a *appRecovery) []byte {
	t.Helper()
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the earlier recovery = %v, want the wait at the drops", err)
	}
	s := a.state(t)
	s.Keys[0].Pub = lineOf(p256Key(t))
	if err := keys.Save(a.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	a.stdout.Reset()
	return markDone(t, a)
}

func markDone(t *testing.T, a *appRecovery) []byte {
	t.Helper()
	if err := machine.SetState(a.paths.Mode, machine.Owner, machine.Done); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func besideDirs(t *testing.T, owner, mark string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(owner))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), filepath.Base(owner)+mark) {
			dirs = append(dirs, filepath.Join(filepath.Dir(owner), e.Name()))
		}
	}
	return dirs
}

func (a *appRecovery) checkSwapped(t *testing.T, old []byte, retired int) {
	t.Helper()
	got := besideDirs(t, a.paths.Owner, "-retired-")
	if len(got) != retired {
		t.Fatalf("beside the owner state directory are the retired directories %v, want %d", got, retired)
	}
	want := ""
	if len(got) == 1 {
		want = got[0]
	}
	if recorded := a.state(t).RetiredDir; recorded != want {
		t.Errorf("the state records the retired directory %q, want %q", recorded, want)
	}
	for _, dir := range got {
		if raw, err := os.ReadFile(filepath.Join(dir, localstate.StateFile)); err != nil || !bytes.Equal(raw, old) { //nolint:gosec // G304: a directory beside the test's own state directory
			t.Errorf("%s holds the state.json\n%s\n(%v), want the earlier owner's\n%s", dir, raw, err, old)
		}
	}
	if got := besideDirs(t, a.paths.Owner, "-recovering-"); len(got) != 0 {
		t.Errorf("beside the owner state directory are the directories %v where a recovery began, want none", got)
	}
}

func TestAFreshStateRecoveryPutsItsStateInPlaceOfAnotherOwnersAndItsRerunGoesOnInIt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		state   string
		prepare func(*testing.T, *appRecovery) []byte
		retired int
	}{
		{name: "the default directory with an earlier recovery under another app key", prepare: otherAppKeyState, retired: 1},
		{name: "a first device, whose default directory does not exist"},
		{name: "a directory that --state names with the state of init owner", state: "mine", prepare: initOwnerState, retired: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac)
			defaultOwner := a.paths.Owner
			if tc.state != "" {
				a.stateFlag = filepath.Join(t.TempDir(), "accounts", tc.state)
				var err error
				if a.paths, err = localstate.Resolve(a.admin.Getenv, a.stateFlag, ""); err != nil {
					t.Fatal(err)
				}
			}
			var old []byte
			if tc.prepare != nil {
				old = tc.prepare(t, a)
			}
			a.freshState = true
			if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the run = %v, want the wait at the drops", err)
			}
			a.checkStep5(t)
			a.checkSwapped(t, old, tc.retired)
			waiting := a.stdout.String()
			a.stdout.Reset()
			if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) || a.stdout.String() != waiting {
				t.Errorf("the rerun = %v and printed\n%s\nwant the wait at the drops and the first run's\n%s", err, a.stdout, waiting)
			}
			a.checkSwapped(t, old, tc.retired)
			if tc.state != "" {
				if got := besideDirs(t, defaultOwner, "-"); len(got) != 0 {
					t.Errorf("beside the default owner directory are %v, want nothing", got)
				}
			}
		})
	}
}

func TestAFreshStateRecoveryThatStopsAtStep3LeavesTheOldStateAndItsRerunTakesUpTheSameDirectory(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	old := initOwnerState(t, a)
	a.freshState = true
	passphrase := a.admin.Passphrase
	a.admin.Passphrase = func(string) ([]byte, error) { return []byte("not the passphrase"), nil }
	if err := a.run(t); err == nil || errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the refusal of 3 wrong passphrases", err)
	}
	if raw, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile)); err != nil || !bytes.Equal(raw, old) || a.mode(t) != machine.Done {
		t.Errorf("after the stop the owner state is\n%s\n(%v) with the mode %q, want the old one, done", raw, err, a.mode(t))
	}
	if got := besideDirs(t, a.paths.Owner, "-retired-"); len(got) != 0 {
		t.Errorf("the stop retired %v, want nothing", got)
	}
	if got := besideDirs(t, a.paths.Owner, "-recovering-"); len(got) != 1 {
		t.Fatalf("the stop left the directories %v where a recovery began, want 1", got)
	}
	a.admin.Passphrase = passphrase
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want the wait at the drops", err)
	}
	a.checkStep5(t)
	a.checkSwapped(t, old, 1)
}

func sealedReadKeyState(t *testing.T, a *appRecovery) (old []byte, store *secretstoretest.Fake, read string) {
	t.Helper()
	store, ok := a.admin.Stores.(*secretstoretest.Fake)
	if !ok {
		t.Fatalf("the world's store is a %T, want the fake", a.admin.Stores)
	}
	pub := p256Key(t)
	a.savedState(t, func(s *keys.State) {
		s.Keys[0].Kind, s.ReadKey, s.ReadKeyStore = policydoc.KindRecovery, lineOf(pub), store.Name()
	})
	return markDone(t, a), store, ssh.FingerprintSHA256(pub)
}

func TestAFreshStateSwapThatCanNotForgetTheOldKeysSaysSoAndKeepsTheSwap(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	old, store, _ := sealedReadKeyState(t, a)
	store.ForgetErr = errors.New("the keyring went away")
	a.freshState = true
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the wait at the drops", err)
	}
	a.checkSwapped(t, old, 1)
	if !strings.Contains(a.out.String(), "tilism: the old state is retired to ") || !strings.Contains(a.out.String(), "the keyring went away") {
		t.Errorf("stderr is\n%s\nwant the line that the store could not forget the retired keys", a.out)
	}
}

var errCut = errors.New("the swap was cut between its renames")

func TestAFreshStateRecoveryCutBetweenItsRenamesFinishesTheSwapOnTheRerun(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	old, store, read := sealedReadKeyState(t, a)
	a.freshState = true
	a.tune = func(p *Publisher) {
		p.swapInOverride = func(paths localstate.Paths, _ string) (string, error) {
			retired := paths.Owner + "-retired-20261123T110800Z"
			if err := os.Rename(paths.Owner, retired); err != nil {
				return "", err
			}
			return retired, errCut
		}
	}
	if err := a.run(t); !errors.Is(err, errCut) {
		t.Fatalf("the run = %v, want it cut between the renames", err)
	}
	if _, err := os.Lstat(a.paths.Owner); !errors.Is(err, fs.ErrNotExist) || a.mode(t) != machine.Started {
		t.Fatalf("after the cut the owner state directory is there (%v) and the mode is %q, want no directory and a started mode", err, a.mode(t))
	}
	a.tune = nil
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want the wait at the drops", err)
	}
	a.checkStep5(t)
	a.checkSwapped(t, old, 1)
	if got := store.Forgotten(); !slices.Contains(got, read) {
		t.Errorf("the store forgot the keys %v, want the retired read key %s among them", got, read)
	}
}

func postedOtherAppKeyState(t *testing.T, a *appRecovery) []byte {
	t.Helper()
	otherAppKeyState(t, a)
	s := a.state(t)
	s.RecoveryKept = []keys.KeptRecord{{ID: "sha256:" + strings.Repeat("6", 64)}}
	if err := keys.Save(a.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	return markDone(t, a)
}

func TestAFreshStateRecoveryRefusesWhatItCanNotKeepApartAndChangesNothing(t *testing.T) {
	t.Parallel()
	errRename := errors.New("the state directory is a mount point")
	tests := []struct {
		name      string
		state     func(*testing.T, *appRecovery) []byte
		prepare   func(t *testing.T, a *appRecovery, old []byte)
		meanwhile func(t *testing.T, a *appRecovery)
		is        error
		says      string
		apart     int
	}{
		{name: "2 directories where a recovery began", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			for _, stamp := range []string{"20261123T110800Z", "20261123T110801Z"} {
				if err := os.Mkdir(a.paths.Owner+"-recovering-"+stamp, 0o700); err != nil {
					t.Fatal(err)
				}
			}
		}, is: errFreshStateMany, apart: 2},
		{name: "a directory where a recovery began that holds an owner state", prepare: func(t *testing.T, a *appRecovery, old []byte) {
			dir := a.paths.Owner + "-recovering-20261123T110800Z"
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, localstate.StateFile), old, 0o600); err != nil {
				t.Fatal(err)
			}
		}, is: errFreshStateHeld, apart: 1},
		{name: "a state that this Tilism Access can't read", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			if err := os.WriteFile(filepath.Join(a.paths.Owner, localstate.StateFile), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, says: "is not a state this Tilism Access reads"},
		{name: "a login certificate that ensure is signing", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			l, err := localstate.TryEnsure(a.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Release() })
		}, is: localstate.ErrBusy, apart: 1},
		{name: "a command of another config base that holds the owner lock of the state directory", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			other := a.paths
			other.ModeLock = filepath.Join(t.TempDir(), "mode.lock")
			mode, err := localstate.LockMode(other)
			if err != nil {
				t.Fatal(err)
			}
			owner, err := mode.LockOwner(other)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = owner.Release(), mode.Release() })
		}, is: localstate.ErrBusy, apart: 1},
		{name: "a first rename of the swap that fails", prepare: func(_ *testing.T, a *appRecovery, _ []byte) {
			a.tune = func(p *Publisher) {
				p.swapInOverride = func(localstate.Paths, string) (string, error) { return "", errRename }
			}
		}, is: errRename, apart: 1},
		{name: "a first rename of the swap that fails over a state that keeps an ID of the drops' records", state: postedOtherAppKeyState,
			prepare: func(_ *testing.T, a *appRecovery, _ []byte) {
				a.tune = func(p *Publisher) {
					p.swapInOverride = func(localstate.Paths, string) (string, error) { return "", errRename }
				}
			}, is: errRename, apart: 1},
		{name: "a state of another account", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			a.savedState(t, func(s *keys.State) {
				s.Keys[0].Kind, s.Tenant = policydoc.KindRecovery, "223e4567-e89b-42d3-a456-426614174000"
			})
		}, is: errStateInUse},
		{name: "a device whose admin key the head holds", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			phone := adminKeyLine(t, a.head(t), "phone")
			a.savedState(t, func(s *keys.State) {
				s.Keys[0].Kind = policydoc.KindRecovery
				s.Keys = append(s.Keys, keys.Key{Label: "old-phone", Pub: phone, Kind: signer.KindFile})
			})
		}, is: errStateInUse, apart: 1},
		{name: "a state of another account that a command of another config base writes after the run first read the state",
			meanwhile: func(t *testing.T, a *appRecovery) {
				a.savedState(t, func(s *keys.State) {
					s.Keys[0].Kind, s.Tenant = policydoc.KindRecovery, "223e4567-e89b-42d3-a456-426614174000"
				})
			}, is: errStateInUse, apart: 1},
		{name: "a device whose read key the head holds", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			read := readKeysSlice(a.head(t))[0].Key
			a.savedState(t, func(s *keys.State) {
				s.Keys[0].Kind, s.ReadKey, s.ReadKeyStore = policydoc.KindRecovery, read, "fake-store"
			})
		}, is: errStateInUse, apart: 1},
		{name: "a state directory that others can reach", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			if err := os.Chmod(a.paths.Owner, 0o750); err != nil { //nolint:gosec // G302: the mode that the refusal is about
				t.Fatal(err)
			}
		}, says: "has mode 0750"},
		{name: "a state directory that is a link", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			target := a.paths.Owner + "-target"
			if err := os.Rename(a.paths.Owner, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, a.paths.Owner); err != nil {
				t.Fatal(err)
			}
		}, says: "is a link"},
		{name: "a directory where a recovery began that others can reach", prepare: func(t *testing.T, a *appRecovery, _ []byte) {
			dir := a.paths.Owner + "-recovering-20261123T110800Z"
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // G302: the mode that the refusal is about
				t.Fatal(err)
			}
		}, says: "has mode 0750", apart: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac)
			state := tc.state
			if state == nil {
				state = initOwnerState
			}
			old := state(t, a)
			if tc.prepare != nil {
				tc.prepare(t, a, old)
			}
			want, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile))
			if err != nil {
				t.Fatal(err)
			}
			if meanwhile := tc.meanwhile; meanwhile != nil {
				passphrase := a.admin.Passphrase
				a.admin.Passphrase = func(prompt string) ([]byte, error) {
					if meanwhile != nil {
						meanwhile(t, a)
						meanwhile = nil
						if want, err = os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile)); err != nil {
							t.Fatal(err)
						}
					}
					return passphrase(prompt)
				}
			}
			a.freshState = true
			if err := a.run(t); err == nil || errors.Is(err, machine.ErrSetupWaiting) || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the run = %v, want an exit 1 error that is %v and says %q", err, tc.is, tc.says)
			}
			if raw, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile)); err != nil || !bytes.Equal(raw, want) || a.mode(t) != machine.Done {
				t.Errorf("after the stop the owner state is\n%s\n(%v) with the mode %q, want it as it was, done", raw, err, a.mode(t))
			}
			if got := besideDirs(t, a.paths.Owner, "-retired-"); len(got) != 0 {
				t.Errorf("the stop retired %v, want nothing", got)
			}
			if got := besideDirs(t, a.paths.Owner, "-recovering-"); len(got) != tc.apart {
				t.Errorf("the stop left the directories %v where a recovery began, want %d", got, tc.apart)
			}
		})
	}
}
