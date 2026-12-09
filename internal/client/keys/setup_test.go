package keys

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/names"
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
		w.withSetupKeys(t)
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
			w.withSetupKeys(t)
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
	both := recoveryLabels[:]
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
			name:    "an sk key and the 2 recovery keys are made, sign a check, and are saved",
			input:   "1\nlaptop\n" + pressEnter,
			keygens: append([]string{"laptop"}, both...),
			want:    func(w *world) []Key { return append([]Key{skKey(w)}, recoveryKeysOf(w)...) },
		},
		{
			name:      "a key file is made under the passphrase typed twice, signs a check, and is saved as software",
			input:     "3\nlaptop\n" + pressEnter,
			typed:     []string{"a good passphrase", "a good passphrase"},
			keygens:   append([]string{"laptop"}, both...),
			madeUnder: "a good passphrase",
			want:      func(w *world) []Key { return append([]Key{softKeyOf(w)}, recoveryKeysOf(w)...) },
		},
		{
			name:    "an exec helper is pinned, signs a check, and is saved as software",
			input:   "2\nmac\n" + helperCmd + "\n" + pressEnter,
			keygens: both,
			want: func(w *world) []Key {
				return append([]Key{macKey(strings.Fields(helperCmd), signer.StorageSoftware)}, recoveryKeysOf(w)...)
			},
		},
		{
			name:  "an exec helper that declares se is saved as se",
			input: "2\nmac\n" + helperCmd + "\n" + pressEnter,
			prepare: func(t *testing.T, _ *world) {
				t.Setenv(signertest.StorageEnv, signer.StorageSE)
			},
			keygens: both,
			want: func(w *world) []Key {
				return append([]Key{macKey(strings.Fields(helperCmd), signer.StorageSE)}, recoveryKeysOf(w)...)
			},
		},
		{
			name:    "a bare signer name is saved as the absolute path it resolves to",
			input:   "2\nmac\nmysigner --\n" + pressEnter,
			keygens: both,
			want: func(w *world) []Key {
				return append([]Key{macKey([]string{filepath.Join(bin, "mysigner"), "--"}, signer.StorageSoftware)}, recoveryKeysOf(w)...)
			},
		},
		{
			name:  "a handle that an earlier run left is used and not replaced",
			input: "1\nlaptop\n" + pressEnter,
			prepare: func(t *testing.T, w *world) {
				writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), "earlier handle")
			},
			keygens: both,
			want:    func(w *world) []Key { return append([]Key{skKey(w)}, recoveryKeysOf(w)...) },
		},
		{
			name:  "a setup that stopped after its first key resumes at the recovery step and makes no second first key",
			input: pressEnter,
			prepare: func(t *testing.T, w *world) {
				w.withKey(t)
			},
			keygens: both,
			want:    func(w *world) []Key { return append([]Key{uncheckedKey(skKey(w))}, recoveryKeysOf(w)...) },
		},
		{
			name:  "a setup that stopped after its first recovery key makes only the second",
			input: pressEnter,
			prepare: func(t *testing.T, w *world) {
				w.withUnchecked(t, []Key{skKey(w), recoveryKeyOf(w)})
			},
			keygens: both[1:],
			want: func(w *world) []Key {
				return []Key{uncheckedKey(skKey(w)), uncheckedKey(recoveryKeyOf(w)), recoveryKeysOf(w)[1]}
			},
		},
		{
			name:  "encrypted recovery key files that an earlier run left are used, with no new key and no passphrase shown",
			input: "",
			prepare: func(t *testing.T, w *world) {
				w.withKey(t)
				handle, err := handleFile(false)
				if err != nil {
					t.Fatal(err)
				}
				for _, label := range both {
					w.leaveRecoveryFile(t, label, handle, w.recovery.PublicKey())
				}
			},
			want: func(w *world) []Key { return append([]Key{uncheckedKey(skKey(w))}, recoveryKeysOf(w)...) },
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
			shown := w.shownPassphrase()
			for _, label := range both {
				got := w.passphrases[label]
				switch made := slices.Contains(tc.keygens, label); {
				case made && (got == "" || got != shown):
					t.Errorf("the recovery key %s was made under %q, want the shown %q", label, got, shown)
				case !made && got != "":
					t.Errorf("the recovery key %s that was there was given %q, want none", label, got)
				}
			}
			if !slices.ContainsFunc(tc.keygens, func(l string) bool { return slices.Contains(both, l) }) && shown != "" {
				t.Errorf("a passphrase %q was shown for recovery keys that were all there", shown)
			}
			if w.passphrases["laptop"] != tc.madeUnder {
				t.Errorf("the first handle was made under %q, want %q", w.passphrases["laptop"], tc.madeUnder)
			}
			readKey := filepath.Join(w.paths.Owner, SealedReadKeyFile)
			if fi, err := os.Stat(readKey); err != nil || fi.Mode().Perm() != 0o600 || !strings.HasPrefix(s.ReadKey, names.ReadKeyFile.Types()[0]+" ") || s.ReadKeyStore != w.stores.Name() {
				t.Errorf("read key %q sealed by %q in %s (%v): want a line of a read key file's type from a 0600 file, and the store that sealed it", s.ReadKey, s.ReadKeyStore, readKey, err)
			}
		})
	}
}

func TestOwnerSetupWithKeysAlreadySavedMakesNoSecondKey(t *testing.T) {
	w := newWorld(t, "", presence)
	before := w.withSetupKeys(t)
	w.initOwnerKeys(t)
	if s := w.ownerState(t); !reflect.DeepEqual(s.Keys, before) || len(w.keygens) != 0 || w.prompt.Len() != 0 {
		t.Errorf("keys %+v, keygens %v, prompt %q; want the 3 saved keys, no keygen and no question", s.Keys, w.keygens, w.prompt)
	}
}

func (w *world) leaveRecoveryFile(t *testing.T, label string, file []byte, pub ssh.PublicKey) {
	t.Helper()
	path := filepath.Join(w.paths.Owner, keysDir, label)
	writeFile(t, path, string(file))
	writeFile(t, path+".pub", string(ssh.MarshalAuthorizedKey(pub)))
}

func TestRecoveryStepRefusals(t *testing.T) {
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
		{"a file that ssh-keygen left in the clear", "1\nlaptop\n" + pressEnter, func(w *world) { w.clearHandles = true },
			"did not put a passphrase on the key", false, nil, true},
		{"a recovery key file in the clear that an earlier run left", "1\nlaptop\n", func(w *world) {
			handle, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(w.paths.Owner, keysDir, recoveryLabels[0]), string(handle))
		}, "is not encrypted", true, nil, false},
		{"a recovery key file that cannot be read says so, not that it is in the clear", "1\nlaptop\n", func(w *world) {
			if err := os.MkdirAll(filepath.Join(w.paths.Owner, keysDir, recoveryLabels[0]), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "can't be read", true, nil, false},
		{"a recovery key file that an earlier run left and init --recover refuses", "1\nlaptop\n", func(w *world) {
			handle, err := handleFile(false)
			if err != nil {
				t.Fatal(err)
			}
			w.leaveRecoveryFile(t, recoveryLabels[0], handle, w.soft.PublicKey())
		}, "is not one that tilism init --recover reads: recoverykey: the public file", true, nil, false},
		{"a recovery key that is the same key as the first, which a policy holds once", "3\nlaptop\n" + pressEnter, func(w *world) {
			w.typed = []string{"a good passphrase", "a good passphrase"}
			w.recovery = w.soft
		}, "is a copy of a key you already have", true, softKeyOf, true},
		{"output that is not a terminal, which would keep the passphrase", "1\nlaptop\n", func(w *world) { w.admin.StderrTerminal = false },
			"stderr is not a terminal", false, nil, false},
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
				t.Errorf("a recovery passphrase was shown = %v, want %v", shown, tc.shown)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Started {
				t.Errorf("mode file = %v, want owner started", stored)
			}
			if has, _ := exists(filepath.Join(w.paths.Owner, keysDir, recoveryLabels[0])); has != tc.handle {
				t.Errorf("the first recovery key's file is in place = %v, want %v", has, tc.handle)
			}
		})
	}
}

func TestOwnerSetupOverAPublishedState(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*State)
		want    error
		keyStep bool
	}{
		{"a setup whose first publish landed", func(*State) {}, nil, false},
		// No code writes this state, since Published and Head are set together, so the row plants the s.Head != nil guard.
		{"a published state with no head", func(s *State) { s.Head = nil }, errRecoveryUnfinished, false},
		{"a recovery whose read key waits for its publish", func(s *State) { s.ReadKeyStaged = true }, errRecoveryUnfinished, false},
		{"a recovery that chose a lost device and has not revoked it", func(s *State) { s.RecoveryLost = []string{s.Keys[0].Pub} }, errRecoveryUnfinished, false},
		{"a head past version 1", func(s *State) { s.Head.Version = 2 }, errRecoveryUnfinished, false},
		{"a head past version 1, over the app's key step", func(s *State) { s.Head.Version = 2 }, errRecoveryUnfinished, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.recordedAccount(t)
			w.setState(t, func(s *State) {
				s.Published, s.NewAccount, s.Head = true, false, &Head{Version: 1, Hash: "sha256:00", Threshold: 1}
				tc.change(s)
			})
			before := w.ownerState(t)
			run := w.initOwner
			if tc.keyStep {
				run = func(t *testing.T) error { return w.initAppKey(t, "mac", helperPubFile(t)) }
			}
			err := run(t)
			if !errors.Is(err, tc.want) || (tc.want != nil && !strings.Contains(err.Error(), "Run tilism init --recover again")) {
				t.Fatalf("init owner = %v, want %v", err, tc.want)
			}
			if s := w.ownerState(t); !reflect.DeepEqual(s.Keys, before.Keys) || len(w.keygens) != 0 {
				t.Errorf("keys %+v and keygens %v, want the keys found and no keygen", s.Keys, w.keygens)
			}
			want := machine.Done
			if tc.want != nil {
				want = machine.Started
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != want {
				t.Errorf("mode file = %v, want owner %v", stored, want)
			}
		})
	}
}

func TestAnAppsKeyStepOnADeviceWithNoStoreAsksNothingAndSealsNothing(t *testing.T) {
	w := newPassphraseWorld(t, "")
	var asked int
	w.admin.Passphrase = func(string) ([]byte, error) { asked++; return nil, io.EOF }
	if err := w.initAppKey(t, "mac", helperPubFile(t), "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("init owner = %v, want the setup to wait for the account token", err)
	}
	if asked != 0 || w.stores.Opens() != 0 {
		t.Errorf("the setup asked for a passphrase %d times and opened %d sealed files, want neither", asked, w.stores.Opens())
	}
	for _, file := range []string{SealedReadKeyFile, SealedSealKeyFile} {
		if _, err := os.Lstat(filepath.Join(w.paths.Owner, file)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the setup left %s (%v)", file, err)
		}
	}
}

func TestOwnerSetupWithAFailingStoreMakesNoKey(t *testing.T) {
	w := newWorld(t, "1\nlaptop\n"+pressEnter, presence)
	signLog := filepath.Join(t.TempDir(), "signer.log")
	t.Setenv(signertest.LogEnv, signLog)
	w.stores.DetectErr = errors.New("the keyring is locked")
	if err := w.initOwner(t); err == nil || !strings.Contains(err.Error(), "the keyring is locked") {
		t.Fatalf("init owner = %v, want an error saying that the keyring is locked", err)
	}
	if len(w.keygens) != 0 || w.prompt.Len() != 0 {
		t.Errorf("keygens %v and prompt %q, want no key made and nothing asked", w.keygens, w.prompt)
	}
	for _, path := range []string{signLog, filepath.Join(w.paths.Owner, keysDir), filepath.Join(w.paths.Owner, localstate.StateFile)} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s exists after a refused setup: %v", path, err)
		}
	}
}

// The test also requires that the walk saw the sealed read key and the sealed seal key, because a walk that found nothing
// would pass.
func TestOwnerSetupLeavesNoPlainPrivateKeyInTheOwnerState(t *testing.T) {
	w := newWorld(t, "1\nlaptop\n"+pressEnter, presence)
	w.initOwnerKeys(t)
	saw := map[string]bool{}
	eachStateFile(t, w.paths.Owner, func(path string, raw []byte) {
		saw[filepath.Base(path)] = true
		if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
			t.Errorf("%s holds a private key with no passphrase", path)
		}
	})
	for _, sealed := range []string{SealedReadKeyFile, SealedSealKeyFile} {
		if !saw[sealed] {
			t.Errorf("the walk did not see %s", sealed)
		}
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
		{"a first key named like a recovery key, which would stand in for it", "1\n" + recoveryLabels[0] + "\n", false, presence, nil, "is the name of one of your recovery keys"},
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

var joinedAccount = Account{Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", URL: "https://coordinator.example.test", Pin: "sha256:" + strings.Repeat("a", 64)}

func (w *world) terminalJoinKeys(t *testing.T, helper *JoinHelper, s State) (JoinKeys, *gate.Gate, JoinKeysSaver, error) {
	t.Helper()
	return w.admin.TerminalJoinKeys(t.Context(), bufio.NewReader(w.admin.In), helper, joinedAccount, w.paths.Owner, "laptop", s)
}

func TestATerminalJoinMakesNoRecoveryKeys(t *testing.T) {
	w := newWorld(t, "1\n"+pressEnter, presence)
	k, g, save, err := w.terminalJoinKeys(t, nil, State{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := w.admin.JoinKey(t.Context(), "laptop", k, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := save(t.Context(), w.paths.Owner, key); err != nil {
		t.Fatal(err)
	}
	s := w.ownerState(t)
	if len(s.Keys) != 1 || s.Keys[0].Label != "laptop" || s.ReadKey == "" || s.SealKey == "" || !slices.Equal(w.keygens, []string{"laptop"}) {
		t.Errorf("the state holds the keys %+v, a read key %q and a seal key %q after the keys %v, want the admin key, the read key and the seal key only", s.Keys, s.ReadKey, s.SealKey, w.keygens)
	}
	if s.Keys[0].Checked == 0 {
		t.Error("the saved admin key was never checked, want the time of the key step's check")
	}
}

func TestTheTerminalKeyStepRefusesKeysThatAreNotThisDevicesOwn(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, w *world) (helper *JoinHelper, s State)
		want  error
	}{
		{"another account", func(t *testing.T, w *world) (*JoinHelper, State) {
			return nil, State{Tenant: "another", CoordinatorURL: joinedAccount.URL, CoordinatorPin: joinedAccount.Pin}
		}, errJoinAccountSet},
		{"another device's key", func(t *testing.T, w *world) (*JoinHelper, State) {
			w.withOtherDevicesKey(t, true)
			return nil, w.ownerState(t)
		}, errOtherKey},
		{"a read key and no admin key of this device", func(t *testing.T, w *world) (*JoinHelper, State) {
			w.saveWithReadKey(t, nil)
			return nil, w.ownerState(t)
		}, errOtherReadKey},
		{"a helper that is not the key that the state holds", func(t *testing.T, w *world) (*JoinHelper, State) {
			w.withKey(t)
			return &JoinHelper{Keys: JoinKeys{AdminPub: w.backup.PublicKey()}}, w.ownerState(t)
		}, errOtherKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "1\n", presence)
			helper, s := tc.setup(t, w)
			if _, _, _, err := w.terminalJoinKeys(t, helper, s); !errors.Is(err, tc.want) || len(w.keygens) != 0 || w.prompt.Len() != 0 {
				t.Errorf("the key step = %v after the keys %v and the prompt %q, want %v and nothing made or asked", err, w.keygens, w.prompt, tc.want)
			}
		})
	}
}
