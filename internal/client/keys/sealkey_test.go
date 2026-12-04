package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func scalarKey(t *testing.T, n byte) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func drawsOf(n *int, keys ...*ecdh.PrivateKey) func() (*ecdh.PrivateKey, error) {
	return func() (*ecdh.PrivateKey, error) {
		k := keys[*n%len(keys)]
		*n++
		return k, nil
	}
}

func p256AdminKey(t *testing.T, label string, k *ecdh.PrivateKey) Key {
	t.Helper()
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Label: label, Pub: keyLine(pub), Storage: kindDevice, Kind: kindDevice}
}

func sealHead(t *testing.T, s State, more ...policydoc.ReadKey) policydoc.Doc {
	t.Helper()
	var admin []policydoc.AdminKey
	for _, k := range s.Keys {
		admin = append(admin, policydoc.AdminKey{Key: k.Pub, Label: k.Label, Kind: k.Kind})
	}
	reads := append([]policydoc.ReadKey{{Key: s.ReadKey, Device: s.Keys[0].Label}}, more...)
	d := policydoc.Doc{
		Tenant: recoveredAccount.Tenant, Version: 3, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: checkTime.Unix() + 3600,
		AdminKeys: policydoc.NewList(admin...), AdminThreshold: 1, ReadKeys: policydoc.NewList(reads...),
	}
	if _, err := policydoc.Encode(&d); err != nil {
		t.Fatalf("the test's head does not encode: %v", err)
	}
	return d
}

func (w *world) sealedSealKey(t *testing.T, store secretstore.Store) string {
	t.Helper()
	got, err := w.admin.ensureSealKey(t.Context(), w.paths.Owner, os.Geteuid(), store, func(string) bool { return false })
	if err != nil {
		t.Fatalf("the sealed seal key does not open: %v", err)
	}
	return got
}

func TestEachSetupRouteMakesASealKeyOnlyWhereThisCLIHoldsIt(t *testing.T) {
	tests := []struct {
		name  string
		input string
		setUp func(t *testing.T, w *world) State
		inApp bool
	}{
		{"the key step on a terminal", "1\nlaptop\n" + pressEnter, func(t *testing.T, w *world) State {
			w.initOwnerKeys(t)
			return w.ownerState(t)
		}, false},
		{"a recovery from the backup key", "", func(t *testing.T, w *world) State {
			k, admin := recoveredFrom(t, w, signer.KindFile, "spare", "recovery")
			s, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{})
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, false},
		{"an app's --signer-cmd setup", "", func(t *testing.T, w *world) State {
			if err := w.initAppKey(t, "mac", helperPubFile(t)); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("init owner = %v, want the setup to wait for the account token", err)
			}
			return w.ownerState(t)
		}, true},
		{"a call into the app", "", func(t *testing.T, w *world) State {
			f := newSignUpFake(t, tenantOf(t))
			if r, _ := w.phoneForm(t, w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))...); r.err != nil {
				t.Fatalf("the phone's first begin = %v", r.err)
			}
			return w.ownerState(t)
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, presence)
			s := tc.setUp(t, w)
			if tc.inApp {
				_, statErr := os.Lstat(filepath.Join(w.paths.Owner, SealedSealKeyFile))
				if s.SealKey != "" || !errors.Is(statErr, fs.ErrNotExist) {
					t.Errorf("the state records the seal key %q, and the sealed file is there (%v); want none and no file", s.SealKey, statErr)
				}
				return
			}
			if s.SealKey == "" {
				t.Fatal("the state records no seal key, want this CLI's")
			}
			if got := w.sealedSealKey(t, w.stores); got != s.SealKey {
				t.Errorf("the sealed seal key is %q, want the %q that the state records", got, s.SealKey)
			}
		})
	}
}

func TestASetupSealsTheSealKeyUnderTheReadKeysPassphraseAndWritesNoPlainKey(t *testing.T) {
	const canary = "canary-passphrase-91e7"
	sealedReadKey := func(t *testing.T, w *world) string {
		t.Helper()
		store := &passphraseStore{a: w.admin, dir: w.paths.Owner}
		readKey, err := ensureReadKey(t.Context(), w.paths.Owner, os.Geteuid(), store)
		forgetKept(store)
		if err != nil {
			t.Fatal(err)
		}
		return readKey
	}
	tests := []struct {
		name  string
		make  func(t *testing.T, w *world) State
		asked int
	}{
		{"the key step", func(t *testing.T, w *world) State {
			s, err := w.admin.saveFirstKey(t.Context(), w.paths.Owner, &passphraseStore{a: w.admin, dir: w.paths.Owner}, skKey(w))
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, 2},
		{"a key step that resumes with the read key sealed", func(t *testing.T, w *world) State {
			readKey := sealedReadKey(t, w)
			s, err := w.admin.saveFirstKey(t.Context(), w.paths.Owner, &passphraseStore{a: w.admin, dir: w.paths.Owner}, skKey(w))
			if err != nil {
				t.Fatal(err)
			}
			if s.ReadKey != readKey {
				t.Fatalf("the resumed key step records the read key %q, want the %q that the earlier run sealed", s.ReadKey, readKey)
			}
			return s
		}, 3},
		{"a device that gains it on a publish", func(t *testing.T, w *world) State {
			s := State{Keys: []Key{skKey(w)}, ReadKey: sealedReadKey(t, w), ReadKeyStore: passphraseStoreName}
			if _, err := w.admin.EnsureSealKey(t.Context(), w.paths.Owner, &s, nil); err != nil {
				t.Fatal(err)
			}
			return s
		}, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program, runs := countingAskpass(t, canary)
			w := newPassphraseWorld(t, program)
			w.admin.Terminal = false
			s := tc.make(t, w)
			if n := runsOf(t, runs); n != tc.asked {
				t.Errorf("the passphrase was asked %d times, want %d", n, tc.asked)
			}
			var sawSealed bool
			eachStateFile(t, w.paths.Owner, func(path string, raw []byte) {
				sawSealed = sawSealed || filepath.Base(path) == SealedSealKeyFile
				if bytes.Contains(raw, []byte(canary)) {
					t.Errorf("%s holds the passphrase", path)
				}
				if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
					t.Errorf("%s holds a private key with no passphrase", path)
				}
			})
			if !sawSealed {
				t.Errorf("the walk did not see %s", SealedSealKeyFile)
			}
			if got := w.sealedSealKey(t, &passphraseStore{a: w.admin, dir: w.paths.Owner}); got != s.SealKey {
				t.Errorf("the seal key opens under the read key's passphrase to %q, want the %q that the state records", got, s.SealKey)
			}
		})
	}
}
