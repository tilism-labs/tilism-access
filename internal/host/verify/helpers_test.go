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

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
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

func newP384Key(name string) keyPair {
	s := sshsigtest.P384("tlmaccess verify test key " + name)
	return keyPair{s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))}
}

type fixture struct {
	t                   testing.TB
	verifier            *sshsig.OpenSSHVerifier
	a, b, f, s, n, r, h keyPair
	rk1, rk2            keyPair
	ag                  keyPair
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	return fixture{
		t: t, verifier: newVerifier(t),
		a: newKey(t, "a"), b: newKey(t, "b"), f: newKey(t, "f"), s: newP384Key("s"), n: newKey(t, "n"), r: newKey(t, "r"), h: newKey(t, "h"),
		rk1: newP384Key("rk1"), rk2: newP384Key("rk2"), ag: newKey(t, "ag"),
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

func (s *fakeState) AppliedCurrent(context.Context) (bundle.Current, bool, error) {
	if s.applied == nil {
		return bundle.Current{}, false, nil
	}
	return s.applied.Current(), true, nil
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

const (
	hostDelegation = "host-s1"
	agentName      = "agent-m"
)

func (x fixture) policyOf(edit func(*policydoc.Doc)) policydoc.Parsed {
	x.t.Helper()
	host := func(name string) policydoc.Entry[policydoc.Host] { return policydoc.Entry[policydoc.Host]{Name: name} }
	d := policydoc.Doc{
		Tenant: testTenant, Version: 1, Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: x.a.line, Label: "laptop-a", Kind: "software"}, policydoc.AdminKey{Key: x.b.line, Label: "laptop-b", Kind: "software"}),
		AdminThreshold: 1, SyncKeys: policydoc.NewList(x.s.line), NarrowingKey: x.n.line, RoutineCA: x.r.line,
		Hosts:  mustEntries(x.t, host("s1"), host("s2")),
		Agents: mustEntries(x.t, policydoc.Entry[policydoc.Agent]{Name: agentName, Value: policydoc.Agent{Key: x.ag.line}}),
		Roles: mustEntries(x.t, policydoc.Entry[policydoc.Role]{Name: "ops", Value: policydoc.Role{
			Account: "deploy2", Groups: policydoc.NewList("docker")}}),
		Delegations: mustEntries(x.t, policydoc.Entry[policydoc.Delegation]{Name: hostDelegation, Value: policydoc.Delegation{
			Keys: policydoc.NewList(x.h.line), Quorum: 1, Expires: 1_950_000_000, Host: "s1",
			Scope: policydoc.Scope{Hosts: policydoc.NewList("s1"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"), MaxTTL: 3600},
		}}),
	}
	if edit != nil {
		edit(&d)
	}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		x.t.Fatal(err)
	}
	v, err := x.verifier.VerifyAll(x.t.Context(), []ssh.PublicKey{x.a.pub()}, policydoc.Namespace, raw, x.sign(policydoc.Namespace, raw, x.a), 1)
	if err != nil {
		x.t.Fatal(err)
	}
	p, err := policydoc.Parse(v)
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

func (x fixture) grantsOf(edit func(*bundle.Grants)) bundle.Parsed {
	x.t.Helper()
	g := x.base()
	g.Agents = mustEntries(x.t, bundle.Entry[bundle.Agent]{Name: agentName, Value: bundle.Agent{Keys: bundle.NewList(x.ag.line)}})
	g.Roles = mustEntries(x.t, bundle.Entry[bundle.AccessRole]{Name: "ops", Value: bundle.AccessRole{
		Account: "deploy2", Groups: bundle.NewList("docker")}})
	g.Accounts = mustEntries(x.t, bundle.Entry[bundle.Account]{Name: "deploy2", Value: bundle.Account{
		RoutinePrincipals: bundle.NewList("deploy2@s1")}})
	g.Delegations = mustEntries(x.t, bundle.Entry[bundle.Delegation]{Name: hostDelegation, Value: bundle.Delegation{
		Keys: bundle.NewList(x.h.line), Quorum: 1, Expires: 1_950_000_000,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList("s1"), Kinds: bundle.NewList("cert"), Accounts: bundle.NewList("deploy")},
	}})
	if edit != nil {
		edit(&g)
	}
	return x.applied(x.encode(g))
}

func (x fixture) delegateFacts(policy func(*policydoc.Doc), grants func(*bundle.Grants)) DelegateFacts {
	x.t.Helper()
	applied := x.grantsOf(grants)
	return DelegateFacts{
		Clock: now, Mark: now, Tenant: testTenant, Server: "s1",
		Head: x.policyOf(policy), HeadOK: true, MarkerAllows: true,
		Applied: applied, AppliedOK: true, Held: []string{x.h.line},
		Live:   LiveRender{Document: applied.Hash(), TakenOK: true},
		Family: rootgroups.Linux,
	}
}

func (x fixture) signedRequest(signer keyPair, edit func(*agentdoc.Request)) (payload, sig []byte) {
	x.t.Helper()
	req := agentdoc.Request{
		Account: "deploy", Agent: agentName, Host: "s1", ID: "0123456789abcdef0123456789abcdef", Reason: "rotate the logs",
		Tenant: testTenant, TS: uint64(now.Unix()), TTL: 1800, //nolint:gosec // a fixed positive time
	}
	if edit != nil {
		edit(&req)
	}
	payload, err := canon.Encode(req)
	if err != nil {
		x.t.Fatal(err)
	}
	sig, err = sshsig.Sign(signer.signer, agentdoc.NamespaceRequest, payload)
	if err != nil {
		x.t.Fatal(err)
	}
	return payload, sig
}

func mustEntries[V any](t testing.TB, pairs ...canon.Entry[V]) canon.Entries[V] {
	t.Helper()
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
