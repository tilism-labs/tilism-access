package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

var now = time.Unix(1_900_000_000, 0)

type keyPair struct {
	signer ssh.Signer
	line   string
}

func (k keyPair) pub() ssh.PublicKey { return k.signer.PublicKey() }

func newKey(t testing.TB, name string) keyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess verify test key " + name))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
}

type fixture struct {
	t                   testing.TB
	verifier            *sshsig.OpenSSHVerifier
	a, b, f, s, n, r, h keyPair
	rk1, rk2            keyPair
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	return fixture{
		t: t, verifier: newVerifier(t),
		a: newKey(t, "a"), b: newKey(t, "b"), f: newKey(t, "f"), s: newKey(t, "s"), n: newKey(t, "n"), r: newKey(t, "r"), h: newKey(t, "h"),
		rk1: newKey(t, "rk1"), rk2: newKey(t, "rk2"),
	}
}

// newVerifier needs the scratch directory that only the build container provides in TLMACCESS_TEST_SCRATCH. Outside the
// image the test is skipped, and inside it the test fails, so that a change to the container cannot drop it unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "verify-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func (x fixture) base() bundle.Grants {
	return bundle.Grants{
		Tenant: testTenant, Server: "s1", Version: 1, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(x.a.line, x.b.line), AdminThreshold: 1,
		SyncKeys: bundle.NewList(x.s.line), NarrowingKey: x.n.line, RoutineCA: x.r.line,
	}
}

func (x fixture) follow(prev []byte, mutate func(*bundle.Grants)) []byte {
	g := x.base()
	g.Version, g.Previous = 2, bundle.RecordID(prev)
	mutate(&g)
	return x.encode(g)
}

func (x fixture) encode(g bundle.Grants) []byte {
	x.t.Helper()
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		x.t.Fatal(err)
	}
	return raw
}

func (x fixture) record(kind bundle.Kind, role, scope string, add bundle.Target) []byte {
	x.t.Helper()
	return x.revocation(kind, bundle.Revocation{Tenant: testTenant, Role: role, Scope: scope, TS: 1, Add: bundle.NewList(add)})
}

func (x fixture) revocation(kind bundle.Kind, rev bundle.Revocation) []byte {
	x.t.Helper()
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		x.t.Fatal(err)
	}
	if len(raw) > commonv1.MaxRecordObject {
		x.t.Fatalf("a record of %d bytes is over the %d that a host takes", len(raw), commonv1.MaxRecordObject)
	}
	return raw
}

func (x fixture) held(namespace string, raw []byte, by ...keyPair) bundle.Stored {
	signers := make([]ssh.PublicKey, len(by))
	for i, k := range by {
		signers[i] = k.pub()
	}
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: namespace, Signers: signers, Load: func() ([]byte, error) { return raw, nil }}
}

func (x fixture) sign(namespace string, raw []byte, by ...keyPair) [][]byte {
	x.t.Helper()
	var sigs [][]byte
	for _, k := range by {
		sig, err := sshsig.Sign(k.signer, namespace, raw)
		if err != nil {
			x.t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	return sigs
}

func (x fixture) applied(raw []byte) bundle.Parsed {
	x.t.Helper()
	v, err := x.verifier.VerifyAll(x.t.Context(), []ssh.PublicKey{x.a.pub()}, bundle.NamespaceGrants, raw, x.sign(bundle.NamespaceGrants, raw, x.a), 1)
	if err != nil {
		x.t.Fatal(err)
	}
	p, err := bundle.Parse(v)
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

func (x fixture) enrolment() Enrolment {
	return Enrolment{Tenant: testTenant, Server: "s1", AdminKeys: []ssh.PublicKey{x.a.pub(), x.b.pub()}, Threshold: 1}
}

type fakeState struct {
	applied      *bundle.Parsed
	enrol        Enrolment
	floor        int
	replaced     []string
	records      []bundle.Stored
	recordsCalls int
}

func (s *fakeState) Applied(context.Context) (bundle.Parsed, bool, error) {
	if s.applied == nil {
		return bundle.Parsed{}, false, nil
	}
	return *s.applied, true, nil
}
func (s *fakeState) Enrolment(context.Context) (Enrolment, error) { return s.enrol, nil }
func (s *fakeState) ThresholdFloor(context.Context) (int, error)  { return s.floor, nil }
func (s *fakeState) Replaced(context.Context) ([]string, error)   { return s.replaced, nil }
func (s *fakeState) Records(context.Context) iter.Seq2[bundle.Stored, error] {
	s.recordsCalls++
	return func(yield func(bundle.Stored, error) bool) {
		for _, r := range s.records {
			if !yield(r, nil) {
				return
			}
		}
	}
}
