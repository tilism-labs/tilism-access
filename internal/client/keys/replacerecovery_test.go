package keys

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

const newRecoveryPrefix = "another "

// initNoHelpers runs `tilism init owner` with the flags in extra as the app runs it, with helper commands that name no program,
// so a form that runs either helper fails.
func (w *world) initNoHelpers(t *testing.T, label, pubFile string, extra ...string) error {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	missing := filepath.Join(t.TempDir(), "no-such-helper")
	args := []string{"owner", "--signer-cmd", missing, "--read-signer-cmd", missing, "--label", label, "--pub", pubFile}
	return m.Init(t.Context(), append(args, extra...))
}

func (w *world) initReplace(t *testing.T, label, pubFile string, recoveryPubs [2]string) error {
	t.Helper()
	return w.initNoHelpers(t, label, pubFile, "--recovery-pub", recoveryPubs[0], "--recovery-pub", recoveryPubs[1], "--replace-recovery-keys", "--json")
}

func (w *world) withKeyStep(t *testing.T) State {
	t.Helper()
	if err := w.initAppKey(t, "mac", helperPubFile(t), "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the key step = %v, want the setup to wait for the account token", err)
	}
	w.out.Reset()
	return w.ownerState(t)
}

func signertestPublic(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(&signertest.Key(name).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func newRecoveryKeysOf(t *testing.T, pubFiles [2]string, prefix string) []Key {
	t.Helper()
	var out []Key
	for i, pubFile := range pubFiles {
		out = append(out, Key{Label: recoveryLabels[i], Pub: keyLine(signertestPublic(t, prefix+recoveryLabels[i])), Storage: signer.StorageSoftware,
			Kind: kindRecovery, Signer: signer.Config{Kind: signer.KindFile, Path: strings.TrimSuffix(pubFile, ".pub")}})
	}
	return out
}

func TestInitOwnerReplaceRecoveryKeysMatchesJSONMd(t *testing.T) {
	t.Setenv(signertest.StorageEnv, signer.StorageSE)
	replacement, _ := appKeyExamples(t)
	w := newWorld(t, "", presence)
	before := w.withKeyStep(t)
	newPubs := w.appRecoveryPubs(t, "another", newRecoveryPrefix)
	for _, run := range []struct {
		name   string
		writes bool
	}{{"the first run", true}, {"the same pair again", false}} {
		w.out.Reset()
		stateFile := filepath.Join(w.paths.Owner, localstate.StateFile)
		statBefore := fileStat(t, stateFile)
		if err := w.initReplace(t, "mac", helperPubFile(t), newPubs); !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("%s = %v, want the setup to wait for the account token", run.name, err)
		}
		if got := w.out.String(); got != replacement {
			t.Errorf("%s printed\n%s\nand the example of cmd/tilism/JSON.md is\n%s", run.name, got, replacement)
		}
		if wrote := !unwritten(statBefore, fileStat(t, stateFile)); wrote != run.writes {
			t.Errorf("%s wrote state.json: %t, want %t", run.name, wrote, run.writes)
		}
	}
	want := before
	want.Keys = append([]Key{before.Keys[0]}, newRecoveryKeysOf(t, newPubs, newRecoveryPrefix)...)
	want.RecoveryReplaced = true
	if got := w.ownerState(t); !reflect.DeepEqual(got, want) {
		t.Errorf("the state holds %+v, want the state of the key step with only the recovery keys replaced and the replacement recorded: %+v", got, want)
	}
}

func TestInitOwnerReplaceRecoveryKeysRefusals(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		pubFile func(t *testing.T) string
		pubs    func(t *testing.T, w *world) [2]string
		is      error
		says    string
	}{
		{name: "a state that stores a head", is: errRecoveryKeysDesignated, prepare: func(t *testing.T, w *world) {
			w.setState(t, func(s *State) { s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:00", Threshold: 1} })
		}},
		{name: "a state that records an account", is: errOtherRecoveryKeys, prepare: func(t *testing.T, w *world) {
			if err := recordAccount(w.paths.Owner, accountToken{Account: joinedAccount}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a --pub key that is not this device's owner key", is: errNoRecoveryKeysToReplace, pubFile: func(t *testing.T) string {
			return pubFileOfSSH(t, signertest.OtherPublicKey())
		}},
		{name: "2 new keys that are 1 key", is: errNewRecoveryKeyHeld, says: "new key for recovery-1 is the same key as recovery-2",
			pubs: func(t *testing.T, w *world) [2]string {
				pubs := w.appRecoveryPubs(t, "another", newRecoveryPrefix)
				return [2]string{pubs[0], pubs[0]}
			}},
		{name: "a new key that is the owner key", is: errNewRecoveryKeyHeld, says: "new key for recovery-1 is the same key as mac",
			pubFile: func(t *testing.T) string {
				return pubFileOfSSH(t, signertestPublic(t, newRecoveryPrefix+recoveryLabels[0]))
			},
			prepare: func(t *testing.T, w *world) {
				w.setState(t, func(s *State) { s.Keys[0].Pub = keyLine(signertestPublic(t, newRecoveryPrefix+recoveryLabels[0])) })
			}},
		{name: "a new key that is this device's read key", is: errNewRecoveryKeyHeld, says: "new key for recovery-1 is the same key as this device's read key",
			prepare: func(t *testing.T, w *world) {
				pub := signertestPublic(t, newRecoveryPrefix+recoveryLabels[0])
				pin, err := signer.Pin(pub)
				if err != nil {
					t.Fatal(err)
				}
				w.setState(t, func(s *State) {
					readSigner := *s.ReadKeySigner
					readSigner.Pub = pin
					s.ReadKey, s.ReadKeySigner = keyLine(pub), &readSigner
				})
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKeyStep(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			pubFile := helperPubFile
			if tc.pubFile != nil {
				pubFile = tc.pubFile
			}
			pubs := func(t *testing.T, w *world) [2]string { return w.appRecoveryPubs(t, "another", newRecoveryPrefix) }
			if tc.pubs != nil {
				pubs = tc.pubs
			}
			before := w.stateBytes(t)
			err := w.initReplace(t, "mac", pubFile(t), pubs(t, w))
			if err == nil || !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("the replacement = %v, want an error that is %v and says %q", err, tc.is, tc.says)
			}
			if after := w.stateBytes(t); !bytes.Equal(before, after) {
				t.Errorf("a refusal changed state.json from %q to %q", before, after)
			}
			if w.out.Len() != 0 {
				t.Errorf("a refusal printed %q on stdout", w.out)
			}
		})
	}
}
