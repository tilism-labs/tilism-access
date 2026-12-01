package readauth

import (
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenantA = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
	procA   = "/tilism.access.owner.v1.OwnerService/ListHosts"
	procB   = "/tilism.access.owner.v1.OwnerService/GetCoordinatorKeys"
)

var issued = time.Unix(1_800_000_000, 0)

func signerN(t testing.TB, n byte) ssh.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = n
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func service(t testing.TB, pin string) *svc.Service {
	t.Helper()
	s, err := svc.New("https://coordinator.example.com:8443", "sha256:"+strings.Repeat(pin, 32), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func audience(t testing.TB, tenant string) string {
	t.Helper()
	a, err := Audience(tenant, service(t, "ab"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func claims(t testing.TB, s ssh.Signer) Claims {
	t.Helper()
	return Claims{Aud: audience(t, tenantA), Exp: issued.Add(Life).Unix(), Iat: issued.Unix(), Key: ssh.FingerprintSHA256(s.PublicKey()), Proc: procA}
}

func forge[C any](t testing.TB, c C, s ssh.Signer, ns string) string {
	t.Helper()
	doc, err := canon.Encode(&c)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, ns, doc)
	if err != nil {
		t.Fatal(err)
	}
	return join(doc, sig)
}

// newVerifier needs a scratch directory whose parents are all closed to other users, which the build container provides
// in TLMACCESS_TEST_SCRATCH. Inside the build image the test fails without it, so that a change to the container cannot
// drop these tests unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of Verify cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "readauth-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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
