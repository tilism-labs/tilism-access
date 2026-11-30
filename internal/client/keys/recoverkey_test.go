package keys

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func backupMedia(t *testing.T, pub string) (file string) {
	t.Helper()
	name := recoveryLabels[0]
	if strings.HasPrefix(pub, "sk-") {
		name = backupLabel
	}
	file = filepath.Join(t.TempDir(), name)
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, file, string(handle))
	writeFile(t, file+".pub", pub+"\n")
	return file
}

func corpusCase(t *testing.T, id string) testvectors.Case {
	t.Helper()
	cases, err := testvectors.Load("recoverykey")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("the recoverykey family has no case %s", id)
	return testvectors.Case{}
}

func (w *world) countLoads() *int {
	n := new(int)
	inner := w.admin.load
	w.admin.load = func(ctx context.Context, c signer.Config, ask signer.Ask) (*gate.Gate, error) {
		*n++
		return inner(ctx, c, ask)
	}
	return n
}

func TestRecoveryKeyTakesOnlyAnEncryptedFileThatSignsForItsPublicFile(t *testing.T) {
	tests := []struct {
		name      string
		spoil     func(t *testing.T, w *world, file string)
		says      string
		wantLoads int
	}{
		{"a plain key file", func(t *testing.T, _ *world, file string) {
			plain, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, file, string(plain))
		}, "is not encrypted", 0},
		{"a key file that is a link", func(t *testing.T, _ *world, file string) {
			real := file + ".real"
			if err := os.Rename(file, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, file); err != nil {
				t.Fatal(err)
			}
		}, "the key file", 0},
		{"a public file that is a link", func(t *testing.T, _ *world, file string) {
			if err := os.Rename(file+".pub", file+".pub.real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(file+".pub.real", file+".pub"); err != nil {
				t.Fatal(err)
			}
		}, "the public key file", 0},
		{"no public file", func(t *testing.T, _ *world, file string) {
			if err := os.Remove(file + ".pub"); err != nil {
				t.Fatal(err)
			}
		}, "the public key file", 0},
		{"a public file of 2 keys", func(t *testing.T, w *world, file string) {
			line := keyLine(w.recovery.PublicKey())
			writeFile(t, file+".pub", line+"\n"+line+"\n")
		}, "public key", 0},
		{"a key file over the cap of a key file", func(t *testing.T, _ *world, file string) {
			writeFile(t, file, strings.Repeat("x", MaxKeyFile+1))
		}, "over its cap", 0},
		{"a public file of another key", func(t *testing.T, w *world, file string) {
			writeFile(t, file+".pub", keyLine(w.soft.PublicKey())+"\n")
		}, "does not hold the key of the private key file", 0},
		{"a key file that opens to another key than its header and its public file name", func(t *testing.T, _ *world, file string) {
			c := corpusCase(t, "recoverykey-accept-ed25519")
			writeFile(t, file, string(c.File("key")))
			writeFile(t, file+".pub", string(c.File("pub")))
		}, "holds another key", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			file := backupMedia(t, keyLine(w.recovery.PublicKey()))
			tc.spoil(t, w, file)
			loads := w.countLoads()
			if _, err := w.admin.RecoveryKey(t.Context(), file); err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("RecoveryKey = %v, want an error saying %q", err, tc.says)
			}
			if *loads != tc.wantLoads {
				t.Errorf("the key was loaded %d times, want %d", *loads, tc.wantLoads)
			}
		})
	}
}

func TestRecoveryKeyIsHeldAsItsPublicKeyIs(t *testing.T) {
	w := newWorld(t, "", presence)
	tests := []struct {
		name string
		pub  string
		want string
	}{
		{"an ed25519 key", keyLine(w.recovery.PublicKey()), signer.KindFile},
		{"a security key", keyLine(w.backup.PublicKey()), signer.KindSK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file := backupMedia(t, tc.pub)
			k, err := w.admin.RecoveryKey(t.Context(), file)
			if err != nil {
				t.Fatal(err)
			}
			if k.Pub != tc.pub || k.Signer.Kind != tc.want || k.Signer.Path != file || k.Checked == 0 {
				t.Errorf("RecoveryKey = %+v, want the key %s held as a %s at %s, checked", k, tc.pub, tc.want, file)
			}
			if _, err := os.Stat(w.paths.Owner); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("RecoveryKey wrote the owner state directory: %v", err)
			}
		})
	}
}

func TestAppRecoveryGateOpensTheRecoveryKeyFileForItsKeyAndStopsAfter3WrongPassphrases(t *testing.T) {
	w := newWorld(t, "", presence)
	file := backupMedia(t, keyLine(w.recovery.PublicKey()))
	k, err := w.admin.RecoveryKey(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	g, err := w.admin.AppRecoveryGate(t.Context(), k)
	if err != nil {
		t.Fatalf("AppRecoveryGate = %v, want a gate", err)
	}
	if got := keyLine(g.PublicKey()); got != k.Pub {
		t.Errorf("the gate signs as %s, want the key %s that the file records", got, k.Pub)
	}
	// A gate with no published policy behind it refuses to register a policy.
	if err := g.Register(policydoc.Namespace, []byte("a policy")); err != nil {
		t.Errorf("registering a policy = %v, want the gate's baseline to be a published policy", err)
	}
	loads := 0
	w.admin.load = func(context.Context, signer.Config, signer.Ask) (*gate.Gate, error) {
		loads++
		return nil, x509.IncorrectPasswordError
	}
	if g, err := w.admin.AppRecoveryGate(t.Context(), k); err == nil || g != nil || !strings.Contains(err.Error(), "wrong 3 times for the key file "+file) {
		t.Errorf("AppRecoveryGate = %v, %v, want no gate and the passphrase wrong 3 times for %s", g, err, file)
	}
	if loads != 3 {
		t.Errorf("the file was opened %d times, want 3", loads)
	}
}

func recoveredFrom(t *testing.T, w *world, kind, label, policyKind string) (Key, policydoc.AdminKey) {
	t.Helper()
	pub := keyLine(w.recovery.PublicKey())
	if kind == signer.KindSK {
		pub = keyLine(w.backup.PublicKey())
	}
	k, err := w.admin.RecoveryKey(t.Context(), backupMedia(t, pub))
	if err != nil {
		t.Fatal(err)
	}
	return k, policydoc.AdminKey{Key: pub, Label: label, Kind: policyKind}
}

var recoveredAccount = Account{Tenant: "123e4567-e89b-42d3-a456-426614174000", URL: "https://coordinator.example", Pin: "sha256:" + strings.Repeat("0a", 32)}

func TestRecoveredStateTakesTheLabelAndKindFromThePolicy(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		label      string
		policyKind string
		refused    bool
	}{
		{"a key file that the policy calls a recovery key", signer.KindFile, "spare", "recovery", false},
		{"a security key that the policy calls sk", signer.KindSK, backupLabel, "sk", false},
		{"a security key that the policy calls software", signer.KindSK, backupLabel, "software", true},
		{"a key file that the policy calls sk", signer.KindFile, backupLabel, "sk", true},
		{"a key file that the policy calls another device's", signer.KindFile, backupLabel, "device", true},
		{"a label that is no name", signer.KindFile, "../escape", "recovery", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			k, admin := recoveredFrom(t, w, tc.kind, tc.label, tc.policyKind)
			s, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{})
			if tc.refused {
				if err == nil {
					t.Fatalf("RecoveredState took the key as a %q of kind %q", tc.label, tc.policyKind)
				}
				if _, statErr := os.Stat(w.paths.Owner); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("the refusal left %s: %v", w.paths.Owner, statErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(w.paths.Owner, keysDir, tc.label)
			got := s.Keys[0]
			if len(s.Keys) != 1 || got.Label != tc.label || got.Kind != tc.policyKind || got.Signer.Path != path || got.Signer.Kind != tc.kind || got.Pub != k.Pub {
				t.Errorf("the key is %+v, want %s of kind %s held as a %s at %s", got, tc.label, tc.policyKind, tc.kind, path)
			}
			if !s.ReadKeyStaged || s.ReadKey == "" || s.ReadKeyStore != w.stores.Name() || s.Published || s.NewAccount || s.Head != nil {
				t.Errorf("the state is %+v, want a staged read key sealed by %s and no head", s, w.stores.Name())
			}
			if (Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin}) != recoveredAccount {
				t.Errorf("the state names %s %s %s, want %+v", s.Tenant, s.CoordinatorURL, s.CoordinatorPin, recoveredAccount)
			}
			for _, ext := range []string{"", ".pub"} {
				if !bytes.Equal(mustRead(t, path+ext), mustRead(t, k.Signer.Path+ext)) {
					t.Errorf("%s is not a copy of %s", path+ext, k.Signer.Path+ext)
				}
			}
			if _, err := os.Stat(filepath.Join(w.paths.Owner, SealedReadKeyFile)); err != nil {
				t.Errorf("the read key was not sealed: %v", err)
			}
		})
	}
}

func TestRecoveredStateRunsAgainOverItsOwnCopiesAndNeverOverAnother(t *testing.T) {
	w := newWorld(t, "", presence)
	k, admin := recoveredFrom(t, w, signer.KindFile, backupLabel, "recovery")
	first, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{})
	if err != nil || again.ReadKey != first.ReadKey {
		t.Fatalf("the rerun gave the read key %q and %v, want %q kept", again.ReadKey, err, first.ReadKey)
	}
	writeFile(t, filepath.Join(w.paths.Owner, keysDir, backupLabel), "another key")
	if _, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{}); err == nil || !strings.Contains(err.Error(), "it is not the key of the file that you gave") {
		t.Errorf("a rerun over another file = %v, want a refusal", err)
	}
	if got := string(mustRead(t, filepath.Join(w.paths.Owner, keysDir, backupLabel))); got != "another key" {
		t.Errorf("the other file was replaced by %q", got)
	}
}

func TestRecoveredStateRefusesAFileThatWasSwappedAfterTheKeyCheck(t *testing.T) {
	tests := []struct {
		name  string
		swap  func(t *testing.T, w *world, file string)
		wants string
	}{
		{"a key file that is plain", func(t *testing.T, _ *world, file string) {
			plain, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, file, string(plain))
		}, "was changed after it was checked"},
		{"a public file of another key", func(t *testing.T, w *world, file string) {
			writeFile(t, file+".pub", keyLine(w.soft.PublicKey())+"\n")
		}, "holds another key than the one that was checked"},
		{"a public file that is gone, which is a read error and not another key", func(t *testing.T, _ *world, file string) {
			if err := os.Remove(file + ".pub"); err != nil {
				t.Fatal(err)
			}
		}, "no such file or directory. Run tilism init --recover again with the file of your recovery key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			k, admin := recoveredFrom(t, w, signer.KindFile, backupLabel, "recovery")
			tc.swap(t, w, k.Signer.Path)
			if _, err := w.admin.RecoveredState(t.Context(), w.paths.Owner, k, admin, recoveredAccount, policydoc.Doc{}); err == nil || !strings.Contains(err.Error(), tc.wants) {
				t.Errorf("RecoveredState = %v, want an error saying %q", err, tc.wants)
			}
			if _, err := os.Stat(w.paths.Owner); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the refusal left %s: %v", w.paths.Owner, err)
			}
		})
	}
}

func TestCheckRecoverableFinishesARunThatWasCutShortAndRefusesAnyOtherState(t *testing.T) {
	w := newWorld(t, "", presence)
	k := recoveryKeyOf(w)
	backup, err := names.KeyLine(k.Pub)
	if err != nil {
		t.Fatal(err)
	}
	own := State{Keys: []Key{k}, ReadKey: "ssh-ed25519 x", Tenant: recoveredAccount.Tenant, CoordinatorURL: recoveredAccount.URL, CoordinatorPin: recoveredAccount.Pin, Published: true, Head: &Head{Version: 1, Threshold: 1}}
	cutShort := own
	cutShort.Published, cutShort.NewAccount, cutShort.Head = false, true, nil
	appCutShort := cutShort
	appCutShort.ReadKeyStore = helperReadKeyStore
	otherAccount := own
	otherAccount.Tenant = "223e4567-e89b-42d3-a456-426614174000"
	otherKey := own
	otherKey.Keys = []Key{softKeyOf(w)}
	tests := []struct {
		name     string
		s        State
		wantDone bool
		wantErr  error
	}{
		{"no state", State{}, false, nil},
		{"the state of this account and this key", own, true, nil},
		{"the state of an owner setup of this account that stopped before its first publish", cutShort, false, errSetupCutShort},
		{"the state of an owner setup of this account that the app began and stopped before its first publish", appCutShort, false, errSetupCutShort},
		{"the state of another account", otherAccount, false, errAccountSet},
		{"the state of another key", otherKey, false, errAccountSet},
		{"a read key and nothing else", State{ReadKey: "ssh-ed25519 x"}, false, errAccountSet},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			done, err := tc.s.CheckRecoverable(recoveredAccount, backup)
			if done != tc.wantDone || !errors.Is(err, tc.wantErr) {
				t.Errorf("CheckRecoverable = %v, %v, want %v, %v", done, err, tc.wantDone, tc.wantErr)
			}
		})
	}
	if resumed, err := cutShort.CheckAppRecoverable(recoveredAccount, backup); resumed || !errors.Is(err, errSetupCutShort) {
		t.Errorf("CheckAppRecoverable of a cut-short owner setup = %v, %v, want false, %v", resumed, err, errSetupCutShort)
	}
}

func TestAcceptedEndsTheStagingOfTheReadKeyOnlyForAPolicyThatHoldsIt(t *testing.T) {
	w := newWorld(t, "", presence)
	readKey := keyLine(w.soft.PublicKey())
	other := keyLine(w.sk.PublicKey())
	tests := []struct {
		name   string
		reads  []policydoc.ReadKey
		staged bool
	}{
		{"a policy with no read key", nil, true},
		{"a policy with another device's read key", []policydoc.ReadKey{{Key: other, Device: "phone"}}, true},
		{"a policy that holds the read key", []policydoc.ReadKey{{Key: other, Device: "phone"}, {Key: readKey, Device: backupLabel}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := State{ReadKey: readKey, ReadKeyStaged: true}
			s.Accepted(policydoc.Doc{Version: 2, ReadKeys: policydoc.NewList(tc.reads...)}, []byte("raw"))
			if s.ReadKeyStaged != tc.staged {
				t.Errorf("after the policy the read key is staged %v, want %v", s.ReadKeyStaged, tc.staged)
			}
		})
	}
}
