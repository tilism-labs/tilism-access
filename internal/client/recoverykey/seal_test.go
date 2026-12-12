package recoverykey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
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

func TestSealWritesAFileThatTheReaderXCryptoAndSSHKeygenRead(t *testing.T) {
	k, scalar := newP256(t)
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	file, err := Seal(scalar, []byte(sealPassphrase), "recovery-1")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	h, err := readHeader(file)
	if err != nil {
		t.Fatal(err)
	}
	var opts bcryptOptions
	if err := ssh.Unmarshal([]byte(h.KdfOpts), &opts); err != nil || opts.Rounds != 100 {
		t.Errorf("the sealed file asks for %d rounds (%v), want 100", opts.Rounds, err)
	}
	got, err := Check(file, ssh.MarshalAuthorizedKey(pub))
	if err != nil || !bytes.Equal(got.Marshal(), pub.Marshal()) {
		t.Fatalf("Check gave %v, %v, want the sealed key", got, err)
	}
	if opened, err := ssh.ParseRawPrivateKeyWithPassphrase(file, []byte(sealPassphrase)); err != nil || !k.Equal(opened) {
		t.Errorf("x/crypto opened %T (%v), want the sealed key", opened, err)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("Check takes the file, and ssh-keygen is not on PATH to open it: %v", err)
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

func TestSealRefusals(t *testing.T) {
	_, scalar := newP256(t)
	tests := []struct {
		name       string
		scalar     []byte
		passphrase []byte
		want       error
	}{
		{"an empty passphrase", scalar, nil, ErrEmptyPassphrase},
		{"a scalar of 0, which is no P-256 key", make([]byte, 32), []byte(sealPassphrase), ErrScalar},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if file, err := Seal(tc.scalar, tc.passphrase, "recovery-1"); file != nil || !errors.Is(err, tc.want) {
				t.Errorf("Seal gave %d bytes and %v, want no file and %v", len(file), err, tc.want)
			}
		})
	}
}
