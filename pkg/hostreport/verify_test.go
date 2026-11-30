package hostreport

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// newVerifier returns the coordinator's verifier with the scratch directory in TLMACCESS_TEST_SCRATCH, since the
// verifier insists every directory above it is closed to other users. Outside the build image the test is skipped
// without it, and inside the image it fails, so that a change to the container cannot drop these tests unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of Verify cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "hostreport-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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

type kind struct {
	name      string
	namespace string
	raw       []byte
	max       int
	verify    func(context.Context, sigdoc.Verifier, ssh.PublicKey, []byte, []byte) error
}

func kinds(t testing.TB) []kind {
	return []kind{
		{"applied", NamespaceApplied, encode(t, baseApplied(t)), MaxAppliedReport, func(ctx context.Context, v sigdoc.Verifier, k ssh.PublicKey, p, s []byte) error {
			_, err := VerifyApplied(ctx, v, k, p, s)
			return err
		}},
		{"logins", NamespaceLogins, encode(t, baseLogins()), MaxLoginReport, func(ctx context.Context, v sigdoc.Verifier, k ssh.PublicKey, p, s []byte) error {
			_, err := VerifyLogins(ctx, v, k, p, s)
			return err
		}},
		{"claims", NamespaceClaims, encode(t, baseClaims()), MaxClaimReport, func(ctx context.Context, v sigdoc.Verifier, k ssh.PublicKey, p, s []byte) error {
			_, err := VerifyClaims(ctx, v, k, p, s)
			return err
		}},
		{"key document", NamespaceHostKey, encode(t, baseKeyDoc(t)), MaxKeyDoc, func(ctx context.Context, v sigdoc.Verifier, k ssh.PublicKey, p, s []byte) error {
			_, err := VerifyKeyDoc(ctx, v, []ssh.PublicKey{k}, p, s)
			return err
		}},
	}
}

func TestVerifyAcceptsAReportOnlyFromTheHostInItsOwnNamespace(t *testing.T) {
	v := newVerifier(t)
	host, other := hostSigner(t, 1), hostSigner(t, 2)
	ks := kinds(t)
	for _, row := range []struct {
		name      string
		k         kind
		signer    ssh.Signer
		namespace string
		want      error
	}{
		{"applied in its own namespace", ks[0], host, NamespaceApplied, nil},
		{"logins in its own namespace", ks[1], host, NamespaceLogins, nil},
		{"claims in its own namespace", ks[2], host, NamespaceClaims, nil},
		{"logins in the claims namespace", ks[1], host, NamespaceClaims, sshsig.ErrNamespace},
		{"applied signed by another host key", ks[0], other, NamespaceApplied, sshsig.ErrUntrustedKey},
		{"logins signed by another host key", ks[1], other, NamespaceLogins, sshsig.ErrUntrustedKey},
		{"claims signed by another host key", ks[2], other, NamespaceClaims, sshsig.ErrUntrustedKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(row.signer, row.namespace, row.k.raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := row.k.verify(t.Context(), v, host.PublicKey(), row.k.raw, sig); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

type refuseAll struct{ t *testing.T }

func (r refuseAll) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	r.t.Error("the verifier was asked to check a payload over its cap")
	return sshsig.Verified{}, errors.New("asked")
}

func TestVerifyRefusesAPayloadOverItsCapBeforeAskingTheVerifier(t *testing.T) {
	for _, k := range kinds(t) {
		t.Run(k.name, func(t *testing.T) {
			big := make([]byte, k.max+1)
			if err := k.verify(t.Context(), refuseAll{t}, hostSigner(t, 1).PublicKey(), big, []byte("sig")); !errors.Is(err, bundle.ErrLimit) {
				t.Errorf("got %v, want %v", err, bundle.ErrLimit)
			}
		})
	}
}
