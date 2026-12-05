package keys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func TestAKeyFileWithAnEmptyPassphrasePathIsAKeyFileWithoutAPassphraseFile(t *testing.T) {
	if _, err := TakeCallRecoveryKey(filepath.Join(t.TempDir(), "recovery-1"), ""); !errors.Is(err, errCallRecoveryFlags) {
		t.Errorf("TakeCallRecoveryKey(file, \"\") = %v, want %v", err, errCallRecoveryFlags)
	}
}

func TestARefusedRecoveryKeyFileNamesTheRunThatGaveIt(t *testing.T) {
	want, err := ssh.NewPublicKey(&signertest.Key("the phone's recovery-1").PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "recovery-1")
	if err := os.WriteFile(other, sealedRecoveryFile(t, "another phone's"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherPub, err := ssh.NewPublicKey(&signertest.Key("another phone's").PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other+".pub", []byte(keyLine(otherPub)+" recovery-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		file string
		is   error
	}{
		{"a file that is not there", filepath.Join(t.TempDir(), "gone"), nil},
		{"another key's file", other, errOtherRecoveryKey},
	} {
		for _, run := range []callRun{runFinish, runFirstPublish} {
			t.Run(tc.name+" in "+string(run), func(t *testing.T) {
				_, err := CallRecoveryKey{file: tc.file, pass: []byte(appRecoveryPassphrase)}.Open(want, run)
				if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.HasSuffix(err.Error(), run.way()) || strings.Contains(err.Error(), recoverCommand) {
					t.Errorf("Open = %v, want an error that ends with %q and holds no %q", err, run.way(), recoverCommand)
				}
			})
		}
	}
}
