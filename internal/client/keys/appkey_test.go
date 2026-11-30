package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

const appKeyHeading = "`tilism init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --recovery-pub FILE --recovery-pub FILE --json`"

func appKeyExamples(t *testing.T) (replacement, keyStep string) {
	t.Helper()
	examples := jsondoctest.Examples(t, appKeyHeading)
	if len(examples) != 2 {
		t.Fatalf("the init owner section of cmd/tilism/JSON.md holds %d json examples, want 2", len(examples))
	}
	return examples[0], examples[1]
}

func (w *world) initAppKey(t *testing.T, label, pubFile string, extra ...string) error {
	t.Helper()
	return w.initAppKeys(t, label, pubFile, w.appRecoveryPubs(t, "app", appRecoveryPrefix), extra...)
}

func (w *world) initAppKeys(t *testing.T, label, pubFile string, recoveryPubs [2]string, extra ...string) error {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	args := []string{"owner", "--signer-cmd", helper(t), "--read-signer-cmd", readHelperCmd(t), "--label", label, "--pub", pubFile}
	for _, f := range recoveryPubs {
		args = append(args, "--recovery-pub", f)
	}
	return m.Init(t.Context(), append(args, extra...))
}

const appRecoveryPassphrase = "the passphrase that the app showed once"

// sealedRecoveryFiles caches the sealed recovery key files by the key's name, because bcrypt takes a second under the
// race detector.
var sealedRecoveryFiles = struct {
	sync.Mutex
	files map[string][]byte
}{files: map[string][]byte{}}

func sealedRecoveryFile(t *testing.T, name string) []byte {
	t.Helper()
	sealedRecoveryFiles.Lock()
	defer sealedRecoveryFiles.Unlock()
	if f, ok := sealedRecoveryFiles.files[name]; ok {
		return f
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(signertest.Key(name), "", []byte(appRecoveryPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	f := pem.EncodeToMemory(block)
	sealedRecoveryFiles.files[name] = f
	return f
}

func (w *world) appRecoveryPubs(t *testing.T, dir, prefix string) [2]string {
	t.Helper()
	var out [2]string
	for i, role := range recoveryLabels {
		pub, err := ssh.NewPublicKey(&signertest.Key(prefix + role).PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(filepath.Dir(w.paths.Owner), dir, role)
		writeFile(t, file, string(sealedRecoveryFile(t, prefix+role)))
		writeFile(t, file+".pub", keyLine(pub)+" "+role+"\n")
		out[i] = file + ".pub"
	}
	return out
}

const appRecoveryPrefix = "the app's "

func pubFileOfSSH(t *testing.T, pk ssh.PublicKey) string {
	t.Helper()
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		t.Fatalf("a %s key has no crypto key", pk.Type())
	}
	file, _ := pubFileOf(t, ck.CryptoPublicKey())
	return file
}

func helperPubFile(t *testing.T) string { return pubFileOfSSH(t, signertest.PublicKey()) }

func (w *world) stateBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.StateFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return raw
}

func (w *world) initInCall(t *testing.T, label string, keys appKeys) (asked []string, err error) {
	t.Helper()
	return w.initInCallWith(t, keys, "owner", "--label", label, "--json")
}

func (w *world) initInCallWith(t *testing.T, keys appKeys, args ...string) (asked []string, err error) {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	err = m.Init(signer.WithCallbacks(t.Context(), appCallback(t, keys, &asked), nil), args)
	return asked, err
}

func inCall(with appKeys) func(t *testing.T, w *world, label string) error {
	return func(t *testing.T, w *world, label string) error {
		_, err := w.initInCall(t, label, phoneKeys(with))
		return err
	}
}

func TestInitOwnerInACallRecordsTheAppsKeysAndResumesFromThem(t *testing.T) {
	t.Setenv(signertest.StorageEnv, signer.StorageSE)
	w := newWorld(t, "", presence)
	var docs [2]string
	var signed []string
	for i, run := range []string{"the first run", "the same keys again"} {
		w.out.Reset()
		asked, err := w.initInCall(t, "phone", phoneKeys(nil))
		if !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("%s = %v, want the setup to wait for the account token", run, err)
		}
		docs[i] = w.out.String()
		firstSign := slices.IndexFunc(asked, func(a string) bool { return strings.HasSuffix(a, " sign") })
		for _, role := range appKeyRoles {
			if at := slices.Index(asked, role+" pub"); at < 0 || firstSign >= 0 && at > firstSign {
				t.Errorf("%s asked the app %q, want %s pub before any signature", run, asked, role)
			}
		}
		for _, a := range asked {
			if strings.HasSuffix(a, " sign") {
				signed = append(signed, run+": "+a)
			}
		}
	}
	want := []Key{{Label: "phone", Pub: keyLine(signertest.PublicKey()), Storage: signer.StorageSE, Kind: signer.StorageSE, Checked: checkTime.Unix(),
		Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", appAdminKeyRole}, Presence: true, Pub: signertest.Pub()}}}
	for _, role := range recoveryLabels {
		pub, err := ssh.NewPublicKey(&appRecoveryKey(role).PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := signer.Pin(pub)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, Key{Label: role, Pub: keyLine(pub), Storage: signer.StorageSoftware, Kind: kindRecovery, Checked: checkTime.Unix(),
			Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", role}, Pub: pin}})
	}
	s := w.ownerState(t)
	if !reflect.DeepEqual(s.Keys, want) || s.ReadKey != keyLine(signertest.OtherPublicKey()) || s.ReadKeyStore != appReadKeyStore {
		t.Errorf("the state holds %+v and the read key %q in %q; want %+v and the app's read key in %q", s.Keys, s.ReadKey, s.ReadKeyStore, want, appReadKeyStore)
	}
	if _, err := os.Lstat(filepath.Join(w.paths.Owner, SealedReadKeyFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a sealed read key file is there (%v), and the app holds the read key", err)
	}
	if !strings.Contains(docs[0], `"waiting_for":["account-token"]`) || docs[1] != docs[0] {
		t.Errorf("the runs printed %q, want 1 document twice that waits for the account token alone", docs)
	}
	if want := []string{"the first run: admin sign", "the first run: recovery-1 sign", "the first run: recovery-2 sign"}; !slices.Equal(signed, want) {
		t.Errorf("the app signed %q, want %q: the key checks in the first run and nothing in the second", signed, want)
	}
}

func TestInitOwnerInACallWithoutJSONNamesNoStepThatACallRefuses(t *testing.T) {
	w := newWorld(t, "", presence)
	if _, err := w.initInCallWith(t, phoneKeys(nil), "owner", "--label", "phone"); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("init owner in a call with no --json = %v, want the setup to wait for the account token", err)
	}
	out := w.out.String()
	if !strings.Contains(out, "--anchor-key '"+keyLine(signertest.PublicKey())+"'") || strings.Contains(out, "--token-file") {
		t.Errorf("the call printed %q, want the anchor flags and no step with --token-file", out)
	}
}

func withRecoveryPubs(pubs func(t *testing.T, w *world) [2]string) func(t *testing.T, w *world, label string) error {
	return func(t *testing.T, w *world, label string) error {
		return w.initAppKeys(t, label, helperPubFile(t), pubs(t, w), "--json")
	}
}

func answeringPub(line string) serveFunc {
	return func(_ []string, _ io.Reader, out, _ io.Writer) int {
		_, _ = io.WriteString(out, line+"\n")
		return 0
	}
}

func withReadSigner(cmd func(t *testing.T) string) func(t *testing.T, w *world, label string) error {
	return func(t *testing.T, w *world, label string) error {
		return w.initAppKey(t, label, helperPubFile(t), "--json", "--read-signer-cmd", cmd(t))
	}
}

func firstRunThen(change func(t *testing.T, w *world)) func(t *testing.T, w *world) {
	return func(t *testing.T, w *world) {
		if err := w.initAppKey(t, "mac", helperPubFile(t), "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("the first run = %v, want the setup to wait for the account token", err)
		}
		w.out.Reset()
		change(t, w)
	}
}

func TestInitOwnerWithTheAppsKeyRefusals(t *testing.T) {
	ed25519Pin := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, ed25519.PublicKeySize))
	tests := []struct {
		name    string
		pub     func(t *testing.T) string
		label   string
		prepare func(t *testing.T, w *world)
		run     func(t *testing.T, w *world, label string) error
		is      error
		text    string
		noSign  bool
	}{
		{name: "the app's read key answers a key that is not P-256", label: "phone", run: inCall(appKeys{appReadKeyRole: answeringPub(ed25519Pin)}), is: signer.ErrHelperOutput, text: "not an uncompressed P-256 point"},
		{name: "the app's recovery key answers a line that is no key", label: "phone", run: inCall(appKeys{recoveryLabels[1]: answeringPub("not a key")}), is: signer.ErrHelperOutput, text: "the app's recovery-2 key"},
		{name: "the app's read key is its admin key", label: "phone", run: inCall(appKeys{appReadKeyRole: signertest.Serve}), is: errAppKeysAreOne},
		{name: "the app's 2 recovery keys are 1 key", label: "phone", run: inCall(appKeys{recoveryLabels[1]: signertest.ServeKey(appRecoveryKey(recoveryLabels[0]))}), is: errAppKeysAreOne,
			text: "as its recovery-1 key and as its recovery-2 key"},
		{name: "the app's keys outside a call", label: "phone", is: errAppKeysOutsideCall, run: func(t *testing.T, w *world, label string) error {
			l, err := localstate.LockMode(w.paths)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Release() }()
			return w.admin.OwnerSetup(t.Context(), machine.SetupInput{Lock: l, Paths: w.paths, Owner: machine.OwnerKey{Label: label, App: true}, JSON: true})
		}},
		{name: "the app's keys over a device that has an owner key", label: "phone", run: inCall(nil), is: errOtherKey,
			prepare: func(t *testing.T, w *world) { w.withKey(t) }},
		{name: "a --pub key that is not the helper's", label: "mac", is: signer.ErrPinMismatch, pub: func(t *testing.T) string {
			file, _ := newPubFile(t)
			return file
		}},
		{name: "a --pub key that is not P-256", label: "mac", text: "must hold an ECDSA P-256 key", pub: func(t *testing.T) string {
			return pubFileOfSSH(t, softSigner(t).PublicKey())
		}},
		{name: "the name of a recovery key", label: recoveryLabels[0], text: "is the name of one of your recovery keys"},
		{name: "a helper whose signature is not one", label: "mac", text: "did not pass its check, so nothing was saved",
			prepare: func(t *testing.T, _ *world) { t.Setenv(signertest.FaultEnv, signertest.FaultGarbage) }},
		{name: "a device that has another key", label: "mac", is: errOtherKey, prepare: func(t *testing.T, w *world) { w.withKey(t) }},
		{name: "a device whose key of this name is another key", label: "laptop", is: errOtherKey, prepare: func(t *testing.T, w *world) { w.withKey(t) }},
		{name: "a device that has a read key and no key of its own", label: "mac", is: errOtherReadKey, noSign: true,
			prepare: func(t *testing.T, w *world) { w.withOtherDevicesKey(t, true) }},
		{name: "a device whose policy is published", label: "mac", is: errPublished, prepare: func(t *testing.T, w *world) {
			w.withBothKeys(t)
			w.setState(t, func(s *State) { s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:00", Threshold: 1} })
		}},
		{name: "a --recovery-pub that is no public file's name", label: "mac", text: "--recovery-pub names the public file of a recovery key file",
			run: withRecoveryPubs(func(t *testing.T, w *world) [2]string {
				pubs := w.appRecoveryPubs(t, "app", appRecoveryPrefix)
				return [2]string{pubs[0], strings.TrimSuffix(pubs[1], ".pub")}
			})},
		{name: "a recovery key file that the reader refuses", label: "mac", text: "is not one that tilism init --recover reads",
			run: withRecoveryPubs(func(t *testing.T, w *world) [2]string {
				pubs := w.appRecoveryPubs(t, "app", appRecoveryPrefix)
				block, err := ssh.MarshalPrivateKey(appRecoveryKey(recoveryLabels[1]), "")
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, strings.TrimSuffix(pubs[1], ".pub"), string(pem.EncodeToMemory(block)))
				return pubs
			})},
		{name: "the app's 2 recovery key files are 1 key", label: "mac", is: errAppKeysAreOne, text: "as its recovery-1 key and as its recovery-2 key",
			run: withRecoveryPubs(func(t *testing.T, w *world) [2]string {
				pubs := w.appRecoveryPubs(t, "app", appRecoveryPrefix)
				return [2]string{pubs[0], pubs[0]}
			})},
		{name: "a second run with other recovery key files", label: "mac", is: errOtherRecoveryKeys,
			prepare: firstRunThen(func(*testing.T, *world) {}),
			run:     withRecoveryPubs(func(t *testing.T, w *world) [2]string { return w.appRecoveryPubs(t, "other", "another ") })},

		{name: "a recovery key that is another device's key on this device", label: "mac", is: errKeyHeld, text: "is one of this device's keys already",
			prepare: func(t *testing.T, w *world) {
				pub, err := ssh.NewPublicKey(&appRecoveryKey(recoveryLabels[0]).PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				phone := Key{Label: "phone", Pub: keyLine(pub), Storage: kindDevice, Kind: kindDevice}
				if err := Save(w.paths.Owner, State{Keys: []Key{phone}}); err != nil {
					t.Fatal(err)
				}
			}},

		{name: "a read signer whose key asks for presence", label: "mac", is: signer.ErrHelper, text: "needs presence", noSign: true,
			run: withReadSigner(func(t *testing.T) string { return helper(t) + " " + touchHelperWord })},
		{name: "a read signer that does not exist", label: "mac", text: "can't be found or used", noSign: true,
			run: withReadSigner(func(t *testing.T) string { return filepath.Join(t.TempDir(), "no-such-helper") })},
		{name: "a read signer that holds the admin key's key", label: "mac", is: errAppKeysAreOne, text: "as its admin key and as its read key", noSign: true,
			run: withReadSigner(helper)},
		{name: "a second run whose read signer answers another key", label: "mac", is: errOtherReadKey, noSign: true,
			prepare: firstRunThen(func(t *testing.T, _ *world) { t.Setenv(readHelperKeyEnv, "another read key") })},
		{name: "a second run over a read key that a file holds", label: "mac", is: errOtherReadKey, noSign: true,
			prepare: firstRunThen(func(t *testing.T, w *world) {
				w.setState(t, func(s *State) { s.ReadKeyStore, s.ReadKeySigner = passphraseStoreName, nil })
			})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			pubFile := helperPubFile
			if tc.pub != nil {
				pubFile = tc.pub
			}
			run := func(t *testing.T, w *world, label string) error { return w.initAppKey(t, label, pubFile(t), "--json") }
			if tc.run != nil {
				run = tc.run
			}
			signLog := filepath.Join(t.TempDir(), "signer.log")
			t.Setenv(signertest.LogEnv, signLog)
			before := w.stateBytes(t)
			err := run(t, w, tc.label)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("init owner with an app's key = %v, want an error that is %v and says %q", err, tc.is, tc.text)
			}
			if after := w.stateBytes(t); !bytes.Equal(before, after) {
				t.Errorf("a refusal changed state.json from %q to %q", before, after)
			}
			if signed, err := signertest.Signing(signLog); tc.noSign && (err != nil || len(signed) != 0) {
				t.Errorf("the admin key's helper signed %v (%v) before the refusal, want nothing", signed, err)
			}
			for _, file := range []string{SealedReadKeyFile, SealedSealKeyFile} {
				if _, err := os.Lstat(filepath.Join(w.paths.Owner, file)); before == nil && !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("a refusal on a new device left %s (%v)", file, err)
				}
			}
			if w.out.Len() != 0 {
				t.Errorf("a refusal printed %q on stdout", w.out)
			}
		})
	}
}

func TestInitOwnerWithTheAppsKeyMatchesJSONMd(t *testing.T) {
	t.Setenv(signertest.StorageEnv, signer.StorageSE)
	signLog := filepath.Join(t.TempDir(), "signer.log")
	t.Setenv(signertest.LogEnv, signLog)
	_, keyStepDoc := appKeyExamples(t)
	var example struct {
		AnchorFlags string `json:"anchor_flags"`
	}
	if err := json.Unmarshal([]byte(keyStepDoc), &example); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, "", presence)
	pubFile := helperPubFile(t)
	var first []byte
	for _, run := range []string{"the first run", "the same key again"} {
		w.out.Reset()
		w.prompt.Reset()
		if err := w.initAppKey(t, "mac", pubFile, "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("%s = %v, want the setup to wait for the account token", run, err)
		}
		if got := w.out.String(); got != keyStepDoc {
			t.Errorf("%s printed\n%s\nand the example of cmd/tilism/JSON.md is\n%s", run, got, keyStepDoc)
		}
		if strings.Contains(w.out.String(), "PRIVATE KEY") || strings.Contains(w.prompt.String(), "PRIVATE KEY") {
			t.Errorf("%s printed a private key", run)
		}
		if first == nil {
			first = w.stateBytes(t)
		} else if !bytes.Equal(first, w.stateBytes(t)) {
			t.Errorf("%s changed state.json", run)
		}
	}
	if signed, err := signertest.Signing(signLog); err != nil || len(signed) != 1 {
		t.Errorf("the helper signed %v (%v), want 1 key check from the first run and none from the second", signed, err)
	}
	var want []Key
	for i, pubFile := range w.appRecoveryPubs(t, "app", appRecoveryPrefix) {
		pub, err := ssh.NewPublicKey(&appRecoveryKey(recoveryLabels[i]).PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, Key{Label: recoveryLabels[i], Pub: keyLine(pub), Storage: signer.StorageSoftware, Kind: kindRecovery,
			Signer: signer.Config{Kind: signer.KindFile, Path: strings.TrimSuffix(pubFile, ".pub")}})
	}
	s := w.ownerState(t)
	if !reflect.DeepEqual(s.Keys[1:], want) {
		t.Errorf("the state holds the recovery keys %+v, want the app's 2 key files %+v", s.Keys[1:], want)
	}
	readPin, err := signer.Pin(signertest.OtherPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if s.ReadKey != keyLine(signertest.OtherPublicKey()) || s.ReadKeyStore != helperReadKeyStore || s.ReadKeySigner == nil || s.ReadKeySigner.Pub != readPin {
		t.Errorf("the state holds the read key %q in %q with the signer %+v, want CMD2's key, held by a helper that is pinned to it", s.ReadKey, s.ReadKeyStore, s.ReadKeySigner)
	}
	w.out.Reset()
	if err := w.initAppKey(t, "mac", pubFile); !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(w.out.String(), example.AnchorFlags+"\n") {
		t.Errorf("the prose form = %v and printed %q, want the anchor flags %q", err, w.out.String(), example.AnchorFlags)
	}
}
