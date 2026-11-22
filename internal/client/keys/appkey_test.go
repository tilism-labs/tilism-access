package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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

func TestInitOwnerWithTheAppsKeyRefusals(t *testing.T) {
	tests := []struct {
		name    string
		pub     func(t *testing.T) string
		label   string
		prepare func(t *testing.T, w *world)
		is      error
		text    string
	}{
		{name: "a --pub key that is not the helper's", label: "mac", is: signer.ErrPinMismatch, pub: func(t *testing.T) string {
			file, _ := newPubFile(t)
			return file
		}},
		{name: "a --pub key that is not P-256", label: "mac", text: "must hold an ECDSA P-256 key", pub: func(t *testing.T) string {
			return pubFileOfSSH(t, softSigner(t).PublicKey())
		}},
		{name: "the name that the backup key gets", label: backupLabel, text: "is the name that your backup key gets"},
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
			before := w.stateBytes(t)
			err := w.initAppKey(t, tc.label, pubFile(t), "--json")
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
