package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

func onPath(t *testing.T, name string) string {
	t.Helper()
	bin := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(bin, name)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	return bin
}

func (w *world) withHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	w.admin.SSHHome = func() (string, error) { return home, nil }
	getenv := w.admin.Getenv
	w.admin.Getenv = func(k string) string {
		if k == "HOME" {
			return home
		}
		return getenv(k)
	}
	return home
}

func (w *world) includeLines() string {
	l := sshconfig.IncludeLines(sshconfig.ConfigPath(w.paths.Owner))
	return l[0] + "\n" + l[1] + "\n"
}

func TestOwnerSetupOffersTheIncludeLineOnlyWhenTheSetupIsDone(t *testing.T) {
	t.Run("done", func(t *testing.T) {
		w := newWorld(t, "y", presence)
		home := w.withHome(t)
		w.recordedAccount(t)
		if err := w.initOwner(t); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(home, ".ssh", "config")) //nolint:gosec // G304: a file in the test's own temporary home
		if err != nil || string(got) != w.includeLines() {
			t.Errorf("~/.ssh/config = %q, %v; want the 2 lines %q", got, err, w.includeLines())
		}
		if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Done {
			t.Errorf("mode file = %v, want owner done", stored)
		}
	})
	t.Run("waiting for the account token", func(t *testing.T) {
		w := newWorld(t, "", presence)
		home := w.withHome(t)
		w.withBothKeys(t)
		w.initOwnerKeys(t)
		if _, err := os.Lstat(filepath.Join(home, ".ssh")); !errors.Is(err, fs.ErrNotExist) || strings.Contains(w.out.String(), "Include") || strings.Contains(w.prompt.String(), "Add them?") {
			t.Errorf("a setup that waits touched ~/.ssh (%v) or offered the line: out %q, questions %q", err, w.out, w.prompt)
		}
	})
}

func TestOwnerSetupWithJSONMakesNoIncludeOffer(t *testing.T) {
	tests := []struct {
		name  string
		extra []string
		offer bool
	}{
		{"--json", []string{"--json"}, false},
		{"no --json", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			home := w.withHome(t)
			w.withBothKeys(t)
			if err := w.initConfirmed(t, goodToken+"\n", false, goodAccount, tc.extra...); err != nil {
				t.Fatal(err)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Done {
				t.Fatalf("mode file = %v, want owner done", stored)
			}
			if offered := strings.Contains(w.out.String(), "Include "); offered != tc.offer || json.Valid(w.out.Bytes()) == tc.offer {
				t.Errorf("stdout %q: offered=%v, want %v, and stdout is a JSON document exactly when there is no offer", w.out, offered, tc.offer)
			}
			if _, err := os.Lstat(filepath.Join(home, ".ssh")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a run with no terminal made ~/.ssh: %v", err)
			}
		})
	}
}

func TestOwnerSetupWhoseOfferFailsSaysThatTheSetupIsDone(t *testing.T) {
	w := newWorld(t, "", presence)
	w.admin.SSHHome = func() (string, error) { return "", errors.New("no such user") }
	w.recordedAccount(t)
	err := w.initOwner(t)
	if err == nil || !strings.Contains(err.Error(), "your owner setup is done") {
		t.Fatalf("init owner = %v, want an error that says the setup is done", err)
	}
	if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Done {
		t.Errorf("mode file = %v, want owner done", stored)
	}
}

func TestOwnerSetupSavesKeysOnlyAfterTheySigned(t *testing.T) {
	helperCmd := helper(t)
	bin := onPath(t, "mysigner")
	macKey := func(cmd []string, storage string) Key { return execKeyOf(t, cmd, storage) }
	tests := []struct {
		name      string
		input     string
		prepare   func(t *testing.T, w *world)
		typed     []string
		keygens   []string
		madeUnder string
		want      func(w *world) []Key
	}{
		{
			name:    "an sk key and its backup are made, sign a check, and are saved",
			input:   "1\nlaptop\n" + pressEnter,
			keygens: []string{"laptop", backupLabel},
			want:    func(w *world) []Key { return []Key{skKey(w), backupKeyOf(w)} },
		},
		{
			name:      "a key file is made under the passphrase typed twice, signs a check, and is saved as software",
			input:     "3\nlaptop\n1\n" + pressEnter,
			typed:     []string{"a good passphrase", "a good passphrase"},
			keygens:   []string{"laptop", backupLabel},
			madeUnder: "a good passphrase",
			want:      func(w *world) []Key { return []Key{softKeyOf(w), backupKeyOf(w)} },
		},
		{
			name:    "an exec helper is pinned, signs a check, and is saved as software",
			input:   "2\nmac\n" + helperCmd + "\n1\n" + pressEnter,
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				return []Key{macKey(strings.Fields(helperCmd), signer.StorageSoftware), backupKeyOf(w)}
			},
		},
		{
			name:    "an owner with no security key chooses the recovery key, which is made under the shown passphrase and saved as kind recovery",
			input:   "2\nmac\n" + helperCmd + "\nneither\n2\n" + pressEnter,
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				return []Key{macKey(strings.Fields(helperCmd), signer.StorageSoftware), recoveryKeyOf(w)}
			},
		},
		{
			name:  "an owner whose security key was staged with key add --pub is not offered the recovery key",
			input: pressEnter,
			prepare: func(t *testing.T, w *world) {
				w.saveWithReadKey(t, []Key{uncheckedKey(softKeyOf(w)), stagedSKKey(w)})
			},
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				return []Key{uncheckedKey(softKeyOf(w)), stagedSKKey(w), backupKeyOf(w)}
			},
		},
		{
			name:  "an exec helper that declares se is saved as se",
			input: "2\nmac\n" + helperCmd + "\n1\n" + pressEnter,
			prepare: func(t *testing.T, _ *world) {
				t.Setenv(signertest.StorageEnv, signer.StorageSE)
			},
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				return []Key{macKey(strings.Fields(helperCmd), signer.StorageSE), backupKeyOf(w)}
			},
		},
		{
			name:    "a bare signer name is saved as the absolute path it resolves to",
			input:   "2\nmac\nmysigner --\n1\n" + pressEnter,
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				return []Key{macKey([]string{filepath.Join(bin, "mysigner"), "--"}, signer.StorageSoftware), backupKeyOf(w)}
			},
		},
		{
			name:  "a handle that an earlier run left is used and not replaced",
			input: "1\nlaptop\n" + pressEnter,
			prepare: func(t *testing.T, w *world) {
				writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), "earlier handle")
			},
			keygens: []string{backupLabel},
			want:    func(w *world) []Key { return []Key{skKey(w), backupKeyOf(w)} },
		},
		{
			name:  "a setup that stopped after its first key resumes at the backup step and makes no second first key",
			input: pressEnter,
			prepare: func(t *testing.T, w *world) {
				w.withKey(t)
			},
			keygens: []string{backupLabel},
			want: func(w *world) []Key {
				first := skKey(w)
				first.Checked = 0
				return []Key{first, backupKeyOf(w)}
			},
		},
		{
			name:  "an encrypted backup handle that an earlier run left is used, with no new key and no passphrase shown",
			input: "",
			prepare: func(t *testing.T, w *world) {
				w.withKey(t)
				handle, err := handleFile(false)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(w.paths.Owner, keysDir, backupLabel), string(handle))
			},
			want: func(w *world) []Key {
				first := skKey(w)
				first.Checked = 0
				return []Key{first, backupKeyOf(w)}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, presence)
			w.typed = tc.typed
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			w.initOwnerKeys(t)
			s := w.ownerState(t)
			if want := tc.want(w); !reflect.DeepEqual(s.Keys, want) {
				t.Errorf("saved keys = %+v, want %+v", s.Keys, want)
			}
			if !reflect.DeepEqual(w.keygens, tc.keygens) {
				t.Errorf("keygen made keys for %v, want %v", w.keygens, tc.keygens)
			}
			got, shown := w.passphrases[backupLabel], w.shownPassphrase()
			switch {
			case slices.Contains(tc.keygens, backupLabel) && (got == "" || got != shown):
				t.Errorf("the backup handle was made under %q, want the shown %q", got, shown)
			case !slices.Contains(tc.keygens, backupLabel) && (got != "" || shown != ""):
				t.Errorf("a backup handle that was there was given %q and a passphrase %q was shown, want neither", got, shown)
			}
			if w.passphrases["laptop"] != tc.madeUnder {
				t.Errorf("the first handle was made under %q, want %q", w.passphrases["laptop"], tc.madeUnder)
			}
			readKey := filepath.Join(w.paths.Owner, SealedReadKeyFile)
			if fi, err := os.Stat(readKey); err != nil || fi.Mode().Perm() != 0o600 || !strings.HasPrefix(s.ReadKey, "ssh-ed25519 ") || s.ReadKeyStore != w.stores.Name() {
				t.Errorf("read key %q sealed by %q in %s (%v): want an ed25519 line from a 0600 file, and the store that sealed it", s.ReadKey, s.ReadKeyStore, readKey, err)
			}
		})
	}
}

func TestOwnerSetupWithKeysAlreadySavedMakesNoSecondKey(t *testing.T) {
	w := newWorld(t, "", presence)
	before := w.withBothKeys(t)
	w.initOwnerKeys(t)
	if s := w.ownerState(t); !reflect.DeepEqual(s.Keys, before) || len(w.keygens) != 0 || w.prompt.Len() != 0 {
		t.Errorf("keys %+v, keygens %v, prompt %q; want the 2 saved keys, no keygen and no question", s.Keys, w.keygens, w.prompt)
	}
}

func TestBackupStepRefusals(t *testing.T) {
	helperCmd := helper(t)
	tests := []struct {
		name     string
		input    string
		prepare  func(w *world)
		wantText string
		handle   bool
		first    func(w *world) Key
		shown    bool
	}{
		{"an input that ends before the owner presses Enter", "1\nlaptop\n", nil, "no answer was given", false, nil, true},
		{"a handle that ssh-keygen left in the clear", "1\nlaptop\n" + pressEnter, func(w *world) { w.clearHandles = true },
			"did not put a passphrase on the key", false, nil, true},
		{"a backup key whose signature has no touch", "1\nlaptop\n" + pressEnter, func(w *world) {
			w.backup = untouchedBackup(t)
		}, "did not pass its check, so nothing was saved", true, nil, true},
		{"a backup handle in the clear that an earlier run left", "1\nlaptop\n", func(w *world) {
			handle, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, backupLabel), string(handle))
		}, "is not encrypted", true, nil, false},
		{"a backup handle that cannot be read says so, not that it is in the clear", "1\nlaptop\n", func(w *world) {
			if err := os.MkdirAll(filepath.Join(w.paths.Owner, keysDir, backupLabel), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "can't be read", true, nil, false},
		{"a backup key that is the same key as the first, which a policy holds once", "1\nlaptop\n" + pressEnter, func(w *world) {
			w.backup = w.sk
		}, "a copy of a key you already have", true, nil, true},
		{"output that is not a terminal, which would keep the passphrase", "1\nlaptop\n", func(w *world) { w.admin.StderrTerminal = false },
			"stderr is not a terminal", false, nil, false},
		{"an input that ends at the question of which key holds the backup, which nobody chose", "2\nmac\n" + helperCmd + "\n", nil,
			"no answer was given", false, func(*world) Key { return execKeyOf(t, strings.Fields(helperCmd), signer.StorageSoftware) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, presence)
			if tc.prepare != nil {
				tc.prepare(w)
			}
			err := w.initOwner(t)
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("init owner = %v, want an error saying %q", err, tc.wantText)
			}
			first := skKey(w)
			if tc.first != nil {
				first = tc.first(w)
			}
			if s := w.ownerState(t); !reflect.DeepEqual(s.Keys, []Key{first}) {
				t.Errorf("saved keys = %+v, want only the first key", s.Keys)
			}
			if shown := w.shownPassphrase() != ""; shown != tc.shown {
				t.Errorf("a backup passphrase was shown = %v, want %v", shown, tc.shown)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Started {
				t.Errorf("mode file = %v, want owner started", stored)
			}
			if has, _ := exists(filepath.Join(w.paths.Owner, keysDir, backupLabel)); has != tc.handle {
				t.Errorf("the backup handle is in place = %v, want %v", has, tc.handle)
			}
		})
	}
}

func TestOwnerSetupMakesNoKeyOnceAPolicyIsPublished(t *testing.T) {
	w := newWorld(t, "", presence)
	w.withKey(t)
	published := w.ownerState(t)
	published.Published = true
	if err := Save(w.paths.Owner, published); err != nil {
		t.Fatal(err)
	}
	if err := w.initOwner(t); !errors.Is(err, errPublished) {
		t.Fatalf("init owner = %v, want errPublished", err)
	}
	if s := w.ownerState(t); len(s.Keys) != 1 || len(w.keygens) != 0 {
		t.Errorf("keys %+v and keygens %v after the refusal, want the first key and no keygen", s.Keys, w.keygens)
	}
}

func untouchedBackup(t *testing.T) *sshsigtest.SK {
	t.Helper()
	sk, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, untouched)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestOwnerSetupWithAFailingStoreMakesNoKey(t *testing.T) {
	locked := errors.New("the keyring is locked")
	tests := []struct {
		name     string
		appKey   bool
		detect   error
		wantText string
	}{
		{"the key step, a store that fails", false, locked, "the keyring is locked"},
		{"the app's key step, a store that fails", true, locked, "the keyring is locked"},
		{"the app's key step, no store and no SSH_ASKPASS", true, secretstore.ErrNoStore, "SSH_ASKPASS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "1\nlaptop\n"+pressEnter, presence)
			signLog := filepath.Join(t.TempDir(), "signer.log")
			t.Setenv(signertest.LogEnv, signLog)
			w.stores.DetectErr = tc.detect
			var err error
			if tc.appKey {
				err = w.initAppKey(t, "mac", helperPubFile(t))
			} else {
				err = w.initOwner(t)
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("init owner = %v, want an error saying %q", err, tc.wantText)
			}
			if len(w.keygens) != 0 || w.prompt.Len() != 0 {
				t.Errorf("keygens %v and prompt %q, want no key made and nothing asked", w.keygens, w.prompt)
			}
			for _, path := range []string{signLog, filepath.Join(w.paths.Owner, keysDir), filepath.Join(w.paths.Owner, localstate.StateFile)} {
				if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s exists after a refused setup: %v", path, err)
				}
			}
		})
	}
}

// The test also requires that the walk saw the sealed read key, because a walk that found nothing would pass.
func TestOwnerSetupLeavesNoPlainPrivateKeyInTheOwnerState(t *testing.T) {
	w := newWorld(t, "1\nlaptop\n"+pressEnter, presence)
	w.initOwnerKeys(t)
	var sawSealed bool
	eachStateFile(t, w.paths.Owner, func(path string, raw []byte) {
		sawSealed = sawSealed || filepath.Base(path) == SealedReadKeyFile
		if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
			t.Errorf("%s holds a private key with no passphrase", path)
		}
	})
	if !sawSealed {
		t.Errorf("the walk did not see %s", SealedReadKeyFile)
	}
}

// TestOwnerSetupRecordsNoReadKeyWhoseSealedCopyDoesNotOpen holds that state.json never records a read key that its store
// can't open again, because every later command would fail to sign.
func TestOwnerSetupRecordsNoReadKeyWhoseSealedCopyDoesNotOpen(t *testing.T) {
	w := newWorld(t, "1\nlaptop\n"+pressEnter, presence)
	w.stores.OpenErr = errors.New("the keyring is locked")
	if err := w.initOwner(t); err == nil || !strings.Contains(err.Error(), "can't be opened through "+w.stores.Name()) {
		t.Fatalf("init owner = %v, want an error that names the store that did not open the key", err)
	}
	if present, _ := localstate.OwnerStatePresent(w.paths.Owner); present {
		t.Error("state.json exists after a read key that did not open")
	}
	if _, err := os.Lstat(filepath.Join(w.paths.Owner, SealedReadKeyFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the sealed read key file after a read key that did not open: Lstat = %v, want it removed", err)
	}
}

// TestOwnerSetupRefusals: a refusal saves no key, so state.json is not there, and leaves the mode started, so that
// status says the setup didn't finish.
func TestOwnerSetupRefusals(t *testing.T) {
	ed25519SK, err := sshsigtest.NewSK(ssh.KeyAlgoSKED25519, presence)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		input    string
		noTTY    bool
		skFlags  byte
		prepare  func(t *testing.T, w *world)
		wantText string
	}{
		{"no terminal to ask or to touch on", "", true, presence, nil, "needs a terminal"},
		{"a key file in the clear that an earlier run left, which would be an admin key with no passphrase", "3\nlaptop\n", false, presence, func(t *testing.T, w *world) {
			handle, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), string(handle))
		}, "is not encrypted"},
		{"a resumed key file that is not an ed25519 key", "3\nlaptop\n", false, presence, func(t *testing.T, w *world) {
			handle, err := handleFile(false)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), string(handle))
			ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if w.soft, err = ssh.NewSignerFromKey(ec); err != nil {
				t.Fatal(err)
			}
		}, "holds a ecdsa-sha2-nistp256 key"},
		{"a label that is not an account name", "1\nMy Laptop\n", false, presence, nil, "a key name starts with"},
		{"a first key named like the backup key, which would stand in for it", "1\n" + backupLabel + "\n", false, presence, nil, "is the name that your backup key gets"},
		{"an input that ends before the question is answered", "", false, presence, nil, "no answer was given"},
		{"a security key whose signature has no touch", "1\nlaptop\n", false, untouched, nil, "did not pass its check, so nothing was saved"},
		{"a signer program that is not there", "2\nmac\n/no/such/signer\n", false, presence, nil, "can't be found or used"},
		{"a resumed handle that is not an ecdsa sk key", "1\nlaptop\n", false, presence, func(t *testing.T, w *world) {
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), "earlier handle")
			w.sk = ed25519SK
		}, "holds a sk-ssh-ed25519@openssh.com key"},
		{"a public half left by a run that stopped between its links", "1\nlaptop\n", false, presence, func(t *testing.T, w *world) {
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop.pub"), "a public half")
		}, "laptop.pub is left from a setup that stopped"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, tc.skFlags)
			w.admin.Terminal = !tc.noTTY
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			err := w.initOwner(t)
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("init owner = %v, want an error saying %q", err, tc.wantText)
			}
			if present, _ := localstate.OwnerStatePresent(w.paths.Owner); present {
				t.Error("state.json exists after a refused key step")
			}
			if _, err := os.Stat(filepath.Join(w.paths.Owner, SealedReadKeyFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a read key was made for a key that was refused: %v", err)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Started {
				t.Errorf("mode file = %v, want owner started", stored)
			}
		})
	}
}
