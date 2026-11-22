package sigdoc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type fakeVerifier struct {
	calls     int
	keys      []ssh.PublicKey
	namespace string
	msg       []byte
	armored   [][]byte
	need      int
	err       error
}

func (f *fakeVerifier) VerifyAll(_ context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	f.calls++
	f.keys, f.namespace, f.msg, f.armored, f.need = keys, namespace, msg, armored, need
	return sshsig.Verified{}, f.err
}

func decodeNothing([]byte) (struct{}, error) {
	return struct{}{}, errors.New("decode ran on bytes that no verifier accepted")
}

// The payload cap is checked before the verifier is asked, which keeps a hostile payload from costing a hash, because
// the verifier reads the whole message.
func TestVerifyRefusesAPayloadOverItsCapBeforeAskingTheVerifier(t *testing.T) {
	for _, row := range []struct {
		name  string
		size  int
		calls int
		want  error
	}{
		{"a payload over the cap", 11, 0, canon.ErrLimit},
		{"a payload at the cap", 10, 1, errRefused},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := &fakeVerifier{err: errRefused}
			_, _, err := Verify(t.Context(), f, nil, 1, Kind{Package: "pkg", Namespace: "ns", MaxBytes: 10}, make([]byte, row.size), nil, decodeNothing)
			if !errors.Is(err, row.want) || f.calls != row.calls {
				t.Errorf("got %v after %d calls of the verifier, want %v after %d", err, f.calls, row.want, row.calls)
			}
		})
	}
}

var errRefused = errors.New("refused")

func TestVerifyPassesTheCallersTermsToTheVerifierAndNamesTheNamespaceInItsRefusal(t *testing.T) {
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	keys, sigs, payload := []ssh.PublicKey{key}, [][]byte{[]byte("a"), []byte("b")}, []byte("doc")
	f := &fakeVerifier{err: errRefused}
	_, _, err = Verify(t.Context(), f, keys, 2, Kind{Package: "pkg", Namespace: "tlmaccess-test", MaxBytes: 10}, payload, sigs, decodeNothing)
	if !errors.Is(err, errRefused) || !strings.HasPrefix(err.Error(), "pkg: signature in tlmaccess-test: ") {
		t.Errorf("got %v, want the verifier's error, led by the caller's package and the namespace", err)
	}
	if len(f.keys) != 1 || !bytes.Equal(f.keys[0].Marshal(), key.Marshal()) || f.namespace != "tlmaccess-test" || !bytes.Equal(f.msg, payload) || len(f.armored) != 2 || f.need != 2 {
		t.Errorf("the verifier was asked %d keys, namespace %q, msg %q, %d signatures and need %d", len(f.keys), f.namespace, f.msg, len(f.armored), f.need)
	}
}

// newVerifier is the real verifier with the scratch directory that only the build container provides in
// TLMACCESS_TEST_SCRATCH. Outside the image the test is skipped, and inside it the test fails, so that a change to the
// container cannot drop it unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "sigdoc-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

// editsAfterVerifying asks the real verifier and then flips the first byte of the message, as a caller that still holds
// the payload could, so that a decode of the payload and not of the Verified's copy shows.
type editsAfterVerifying struct{ real Verifier }

func (e editsAfterVerifying) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	out, err := e.real.VerifyAll(ctx, keys, namespace, msg, armored, need)
	msg[0] ^= 1
	return out, err
}

func TestVerifyDecodesTheCopyThatWasVerifiedAndNotThePayloadThatTheCallerStillHolds(t *testing.T) {
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("doc")
	sig, err := sshsig.Sign(signer, "tlmaccess-test", payload)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Verify(t.Context(), editsAfterVerifying{newVerifier(t)}, []ssh.PublicKey{signer.PublicKey()}, 1, Kind{Package: "pkg", Namespace: "tlmaccess-test", MaxBytes: 10}, payload, [][]byte{sig},
		func(b []byte) (string, error) { return string(b), nil })
	if err != nil || got != "doc" {
		t.Errorf("got %q and %v, want the document that was signed, %q", got, err, "doc")
	}
}
