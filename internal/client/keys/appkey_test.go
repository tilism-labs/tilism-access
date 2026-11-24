package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

const appKeyHeading = "`tilism init owner --signer-cmd CMD --label LABEL --pub FILE --json`"

func (w *world) initAppKey(t *testing.T, label, pubFile string, extra ...string) error {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	args := append([]string{"owner", "--signer-cmd", helper(t), "--label", label, "--pub", pubFile}, extra...)
	return m.Init(t.Context(), args)
}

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

func answeringPub(line string) serveFunc {
	return func(_ []string, _ io.Reader, out, _ io.Writer) int {
		_, _ = io.WriteString(out, line+"\n")
		return 0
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
		{name: "a device whose policy is published", label: "mac", is: errPublished, prepare: func(t *testing.T, w *world) {
			w.withBothKeys(t)
			w.setState(t, func(s *State) { s.Published = true })
		}},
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
			before := w.stateBytes(t)
			err := run(t, w, tc.label)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("init owner with an app's key = %v, want an error that is %v and says %q", err, tc.is, tc.text)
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

func (w *world) noReadKey(t *testing.T, stream string, out *bytes.Buffer) {
	t.Helper()
	leaked := strings.Contains(out.String(), "PRIVATE KEY")
	for _, line := range w.readKeyLines(t) {
		leaked = leaked || strings.Contains(out.String(), line)
	}
	if leaked {
		t.Errorf("%s holds the read key", stream)
	}
}

func TestInitOwnerWithTheAppsKeyMatchesJSONMd(t *testing.T) {
	t.Setenv(signertest.StorageEnv, signer.StorageSE)
	signLog := filepath.Join(t.TempDir(), "signer.log")
	t.Setenv(signertest.LogEnv, signLog)
	examples := jsondoctest.Examples(t, appKeyHeading)
	if len(examples) != 1 {
		t.Fatalf("the init owner section of cmd/tilism/JSON.md holds %d json examples, want 1", len(examples))
	}
	var example struct {
		AnchorFlags string `json:"anchor_flags"`
	}
	if err := json.Unmarshal([]byte(examples[0]), &example); err != nil {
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
		if got := w.asExample(t, w.out.String()); got != examples[0] {
			t.Errorf("%s printed\n%s\nand the example of cmd/tilism/JSON.md is\n%s", run, got, examples[0])
		}
		w.noReadKey(t, "stdout", w.out)
		w.noReadKey(t, "stderr", w.prompt)
		if first == nil {
			first = w.stateBytes(t)
		} else if !bytes.Equal(first, w.stateBytes(t)) {
			t.Errorf("%s changed state.json", run)
		}
	}
	if signed, err := signertest.Signing(signLog); err != nil || len(signed) != 1 {
		t.Errorf("the helper signed %v (%v), want 1 key check from the first run and none from the second", signed, err)
	}
	w.out.Reset()
	if err := w.initAppKey(t, "mac", pubFile); !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(w.asExample(t, w.out.String()), example.AnchorFlags+"\n") {
		t.Errorf("the prose form = %v and printed %q, want the anchor flags %q", err, w.out.String(), example.AnchorFlags)
	}
}

func (w *world) asExample(t *testing.T, out string) string {
	t.Helper()
	readKey := w.ownerState(t).ReadKey
	if n := strings.Count(out, readKey); readKey == "" || n != 1 {
		t.Fatalf("the output holds the read key %d times, want 1: %s", n, out)
	}
	return strings.Replace(out, readKey, exampleReadKey, 1)
}
