package publish

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

const recoverAppHeading = "`tilism init --recover --key FILE --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --confirm-tenant T --confirm-url U --confirm-pin P [--lost LABEL] [--confirm-drops HASH | --drop-carry] [--fresh-state] [--drop-method ID | --keep-methods] [--confirm-methods HASH] --json`"

func TestTheAppsRecoveryDocumentIsEveryExampleOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, recoverAppHeading)
	if len(examples) != 7 {
		t.Fatalf("the app's recovery section of cmd/tilism/JSON.md holds %d json examples, want 7", len(examples))
	}
	for i, example := range examples {
		var doc recoverAppDoc
		dec := json.NewDecoder(strings.NewReader(example))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("example %d is not a document of this type: %v", i+1, err)
		}
		doc.V = 0
		for _, list := range []*[]string{&doc.LabelsTaken, &doc.WaitingFor} {
			if len(*list) == 0 {
				*list = nil
			}
		}
		if len(doc.Candidates) == 0 {
			doc.Candidates = nil
		}
		if len(doc.CutRefused) == 0 {
			doc.CutRefused = nil
		}
		var out bytes.Buffer
		if err := writeRecoverAppDoc(&out, doc); err != nil {
			t.Fatal(err)
		}
		if out.String() != example {
			t.Errorf("example %d is written as\n%s\nand the example of cmd/tilism/JSON.md is\n%s", i+1, out.String(), example)
		}
	}
}

func TestTheDoneReportNamesTheRetiredDirectoryWhileItExists(t *testing.T) {
	t.Parallel()
	owner := filepath.Join(t.TempDir(), "owner")
	dir := owner + "-retired-20261123T110800Z"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := doneReportOf(owner, keys.State{}).Retired; got != nil {
		t.Errorf("the report of a state that records no retired directory names %+v, want none", got)
	}
	want := recoverAppRetired{Dir: dir, Since: "2026-11-23T11:08:00Z"}
	if got := doneReportOf(owner, keys.State{RetiredDir: dir}).Retired; got == nil || *got != want {
		t.Errorf("the report names %+v, want %+v", got, want)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if got := doneReportOf(owner, keys.State{RetiredDir: dir}).Retired; got != nil {
		t.Errorf("the report of a directory that is gone names %+v, want none", got)
	}
}

func TestCheckAppRecoverFlagsRefusesWhatNeedsAFileBeforeAnythingIsOpened(t *testing.T) {
	p256 := newKeyLine(t)
	sealed, sealedPub := sealedRecoveryKey(t)
	handlePub := skPubLine(t)
	tests := []struct {
		name, label, pub, recoveryFile, recoveryPub string
		refusal                                     string
	}{
		{"flags that pass", "mac-2", p256, sealed, sealedPub, ""},
		{"a label in upper case", "Mac", p256, sealed, sealedPub, "--label"},
		{"a --pub of another type", "mac-2", keyLineOf(t), sealed, sealedPub, "--pub"},
		{"a --pub that is no key", "mac-2", "no key", sealed, sealedPub, "--pub"},
		{"a recovery key of an sk type, whatever its key file holds", "mac-2", p256, "no key\n", handlePub, "security key's handle"},
		{"a key file that is no recovery key file", "mac-2", p256, "no key\n", sealedPub, "not a recovery key file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			pubFile, keyFile := write("app.pub", tc.pub+"\n"), write("recovery", tc.recoveryFile)
			write("recovery.pub", tc.recoveryPub+"\n")
			m := machine.New(func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			})
			m.Out = &bytes.Buffer{}
			m.RecoverApp = func(_ context.Context, in machine.SetupInput) error {
				_, err := checkAppRecoverFlags(in)
				return err
			}
			err := m.Init(t.Context(), []string{"--recover", "--key", keyFile, "--signer-cmd", "helper", "--read-signer-cmd", "reader",
				"--label", tc.label, "--pub", pubFile, "--confirm-tenant", "T", "--confirm-url", "U", "--confirm-pin", "P", "--json"})
			switch {
			case tc.refusal == "" && err != nil:
				t.Errorf("Init = %v, want the flags to pass", err)
			case tc.refusal == "":
			case !errors.Is(err, machine.ErrUsage) || !strings.Contains(err.Error(), tc.refusal):
				t.Errorf("Init = %v, want a usage error that says %q", err, tc.refusal)
			case strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), tc.label):
				t.Errorf("the refusal %q repeats a path or the label", err)
			}
		})
	}
}

func sealedRecoveryKey(t *testing.T) (file, pubLine string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := recoverykey.Seal(scalar, []byte("passphrase"), "recovery-1")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(sealed), lineOf(pub)
}

func skPubLine(t *testing.T) string {
	t.Helper()
	sk, err := sshsigtest.NewSK(ssh.KeyAlgoSKED25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	return lineOf(sk.PublicKey())
}
