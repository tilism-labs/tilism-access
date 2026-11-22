package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

const testNamespace = "tlmaccess-test"

type keyKind struct {
	name       string
	keygenArgs []string
	generate   func(t *testing.T) ssh.Signer
}

var keyKinds = []keyKind{
	{"ed25519", []string{"-t", "ed25519"}, func(t *testing.T) ssh.Signer {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return signerFor(t, k)
	}},
	{"ecdsa-p256", []string{"-t", "ecdsa", "-b", "256"}, func(t *testing.T) ssh.Signer { return ecdsaSigner(t, elliptic.P256()) }},
	{"ecdsa-p384", []string{"-t", "ecdsa", "-b", "384"}, func(t *testing.T) ssh.Signer { return ecdsaSigner(t, elliptic.P384()) }},
	{"ecdsa-p521", []string{"-t", "ecdsa", "-b", "521"}, func(t *testing.T) ssh.Signer { return ecdsaSigner(t, elliptic.P521()) }},
	{"rsa-2048", []string{"-t", "rsa", "-b", "2048"}, func(t *testing.T) ssh.Signer {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return signerFor(t, k)
	}},
}

func ecdsaSigner(t *testing.T, c elliptic.Curve) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signerFor(t, k)
}

func signerFor(t *testing.T, key any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ed25519Signer(t *testing.T) ssh.Signer { return keyKinds[0].generate(t) }

// runOpenSSH runs ssh-keygen with stdin and returns its stdout. The build image ships OpenSSH, so a missing binary
// fails the test rather than skipping it.
func runOpenSSH(t *testing.T, stdin []byte, args ...string) ([]byte, error) {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatalf("ssh-keygen is not installed, and the cross-checks need it: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), path, args...) //nolint:gosec // G204: the path is looked up and each caller passes literal arguments
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), &openSSHError{err: err, stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

type openSSHError struct {
	err    error
	stderr string
}

func (e *openSSHError) Error() string { return e.err.Error() + ": " + e.stderr }
func (e *openSSHError) Unwrap() error { return e.err }

func opensshVerify(t *testing.T, pk ssh.PublicKey, namespace string, msg, sig []byte) error {
	t.Helper()
	dir := t.TempDir()
	signers := filepath.Join(dir, "allowed_signers")
	sigFile := filepath.Join(dir, "msg.sig")
	line := "signer@example.com namespaces=\"" + namespace + "\" " + string(ssh.MarshalAuthorizedKey(pk))
	if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := runOpenSSH(t, msg, "-Y", "verify", "-f", signers, "-I", "signer@example.com", "-n", namespace, "-s", sigFile)
	return err
}

// forgery describes an SSHSIG built by hand. Zero fields take the values of a good signature, so a test names only the
// one thing it breaks.
type forgery = sshsigtest.Forgery

var lenPrefixed = sshsigtest.LenPrefixed

func ptr[T any](v T) *T { return &v }

func mustSign(t *testing.T, s ssh.Signer, msg []byte) []byte {
	t.Helper()
	sig, err := Sign(s, testNamespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func mustSignature(t *testing.T, s ssh.Signer, data []byte) *ssh.Signature {
	t.Helper()
	sig, err := s.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func rawBlob(t *testing.T, armored []byte) []byte {
	t.Helper()
	raw, err := dearmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func verifyWith(s ssh.Signer, namespace string, msg, sig []byte) error {
	_, err := Verify([]ssh.PublicKey{s.PublicKey()}, namespace, msg, sig)
	return err
}

// stubKey accepts every signature, so a refusal of it comes from this package's own checks and not from the
// x/crypto verifier underneath.
type stubKey struct{ typ string }

func (k stubKey) Type() string                      { return k.typ }
func (k stubKey) Marshal() []byte                   { return []byte("stub:" + k.typ) }
func (stubKey) Verify([]byte, *ssh.Signature) error { return nil }

type stubSigner struct {
	key ssh.PublicKey
	sig *ssh.Signature
}

func (s stubSigner) PublicKey() ssh.PublicKey                       { return s.key }
func (s stubSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return s.sig, nil }

// skSigner stands in for a FIDO authenticator with a software key, so the sk-* key types can be tested without a
// device.
type skSigner = sshsigtest.SK

const skApplication = sshsigtest.Application

var skTypes = []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256}

func newSKSigner(t *testing.T, typ string, flags byte) *skSigner {
	t.Helper()
	s, err := sshsigtest.NewSK(typ, flags)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func forge(t *testing.T, s ssh.Signer, msg []byte, f forgery) []byte {
	t.Helper()
	out, err := sshsigtest.Forge(s, testNamespace, msg, f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
