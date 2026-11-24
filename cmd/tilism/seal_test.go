package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
)

const sealPassphrase = "a test recovery passphrase"

func newP256(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return k, scalar
}

func TestTheExportSealsAFileThatTheReaderAndSSHKeygenRead(t *testing.T) {
	k, scalar := newP256(t)
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte(sealPassphrase)
	file, refusal := sealRecoveryKey(scalar, pass, []byte("recovery-1"))
	if refusal != "" {
		t.Fatalf("the export refused with %q", refusal)
	}
	if !bytes.Equal(scalar, make([]byte, len(scalar))) || !bytes.Equal(pass, make([]byte, len(pass))) {
		t.Error("the export left its copy of the scalar or of the passphrase as it was given, want both zeroed")
	}
	pubFile := ssh.MarshalAuthorizedKey(pub)
	got, err := recoverykey.Check(file, pubFile)
	if err != nil || !bytes.Equal(got.Marshal(), pub.Marshal()) {
		t.Fatalf("the reader gave %v, %v, want the sealed key", got, err)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("the reader takes the file, and ssh-keygen is not on PATH to open it: %v", err)
	}
	path := filepath.Join(t.TempDir(), "recovery-1")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), keygen, "-y", "-P", sealPassphrase, "-f", path).Output() //nolint:gosec // G204: the ssh-keygen of the build image, on a file that the test wrote
	if err != nil {
		t.Fatalf("ssh-keygen -y could not open the file: %v", err)
	}
	opened, _, _, _, err := ssh.ParseAuthorizedKey(out)
	if err != nil || !bytes.Equal(opened.Marshal(), pub.Marshal()) {
		t.Errorf("ssh-keygen -y gave %q (%v), want the sealed key %s", strings.TrimSpace(string(out)), err, ssh.FingerprintSHA256(pub))
	}
}

func TestTheExportRefusals(t *testing.T) {
	_, scalar := newP256(t)
	label := []byte("recovery-1")
	tests := []struct {
		name       string
		scalar     []byte
		passphrase []byte
		comment    []byte
		want       string
	}{
		{"an empty passphrase", scalar, nil, label, sealEmptyPassphrase},
		{"a scalar of 0, which is no P-256 key", make([]byte, 32), []byte(sealPassphrase), label, sealScalar},
		{"a passphrase over its bound", scalar, bytes.Repeat([]byte("a"), maxSealPassphrase+1), label, sealTooLong},
		{"a comment over its bound", scalar, []byte(sealPassphrase), bytes.Repeat([]byte("a"), maxSealComment+1), sealTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if file, refusal := sealRecoveryKey(bytes.Clone(tc.scalar), bytes.Clone(tc.passphrase), tc.comment); file != nil || refusal != tc.want {
				t.Errorf("the export gave %d bytes and %q, want no file and %q", len(file), refusal, tc.want)
			}
		})
	}
}
