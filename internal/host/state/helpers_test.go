package state

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// TestMain makes the test user stand in for root and points TMPDIR at a place rootowned accepts, because the store refuses
// a directory that anyone else could replace and /tmp is one.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const nowUnix = 1_900_000_000

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

var (
	now     = time.Unix(nowUnix, 0)
	errBoom = errors.New("boom")
)

type keyPair struct {
	signer ssh.Signer
	line   string
}

func (k keyPair) pub() ssh.PublicKey { return k.signer.PublicKey() }

func newKey(t testing.TB, name string) keyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess state test key " + name))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
}

// newVerifier is the real verifier with a scratch directory it accepts. Outside the build container, which alone provides
// TLMACCESS_TEST_SCRATCH, the test is skipped, and inside it the test fails, so a change to the container cannot drop it
// unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "state-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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

type env struct {
	t        *testing.T
	dir      string
	store    *Store
	run      *runnertest.Fake
	verifier *sshsig.OpenSSHVerifier
	a, b, f  keyPair
	hash     string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a state directory is traversable by its owner
		t.Fatal(err)
	}
	e := &env{t: t, dir: dir, run: &runnertest.Fake{}, verifier: newVerifier(t), a: newKey(t, "a"), b: newKey(t, "b"), f: newKey(t, "f")}
	e.store = e.open()
	return e
}

func (e *env) open() *Store {
	e.t.Helper()
	s, err := Open(e.dir, e.run, e.verifier)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) doc(threshold uint64, by ...keyPair) (verify.Signed, bundle.Parsed) {
	e.t.Helper()
	return e.docAfter(1, "", threshold, by...)
}

func (e *env) docAfter(version uint64, previous string, threshold uint64, by ...keyPair) (verify.Signed, bundle.Parsed) {
	e.t.Helper()
	return e.signed(e.grants(version, previous, threshold), by...)
}

func (e *env) grants(version uint64, previous string, threshold uint64) bundle.Grants {
	return bundle.Grants{
		Tenant: testTenant, Server: "s1", Version: version, Previous: previous, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(e.a.line, e.b.line), AdminThreshold: threshold,
	}
}

func (e *env) signed(g bundle.Grants, by ...keyPair) (verify.Signed, bundle.Parsed) {
	e.t.Helper()
	_, raw, err := bundle.NewGrantsDraft(g)
	e.must(err)
	var sigs [][]byte
	var keys []ssh.PublicKey
	for _, k := range by {
		sig, err := sshsig.Sign(k.signer, bundle.NamespaceGrants, raw)
		e.must(err)
		sigs, keys = append(sigs, sig), append(keys, k.pub())
	}
	v, err := e.verifier.VerifyAll(e.t.Context(), keys, bundle.NamespaceGrants, raw, sigs, 1)
	e.must(err)
	doc, err := bundle.Parse(v)
	e.must(err)
	return verify.Signed{Raw: raw, Sigs: sigs}, doc
}

func (e *env) sign(raw []byte, k keyPair) [][]byte {
	e.t.Helper()
	sig, err := sshsig.Sign(k.signer, bundle.NamespaceGrants, raw)
	e.must(err)
	return [][]byte{sig}
}

func (e *env) rec(n string) (verify.Signed, verify.RecordVerdict) {
	in := verify.Signed{Raw: []byte("record " + n), Sigs: [][]byte{[]byte("signature " + n)}}
	return in, verify.RecordVerdict{
		Verdict: verify.Verdict{Outcome: verify.Accepted}, Kept: true, Namespace: bundle.NamespaceRevokeOwner, Signers: []ssh.PublicKey{e.a.pub()},
	}
}

func (e *env) enrolment() verify.Enrolment {
	return verify.Enrolment{Tenant: testTenant, Server: "s1", AdminKeys: []ssh.PublicKey{e.a.pub(), e.b.pub()}, Threshold: 1, Version: 4}
}

var accountsRecord = accounts.Record{
	Applied: []rootgroups.Pair{{Account: "deploy", Group: "www-data"}},
	Ours:    []rootgroups.Pair{{Account: "deploy", Group: "www-data"}},
	Created: []string{"deploy"},
}

var replacedHash = bundle.RecordID([]byte("a delegated document"))

var (
	undoneHash   = bundle.RecordID([]byte("an unconfirmed document"))
	undoneHashes = []string{undoneHash}
)

func (e *env) populate() {
	e.t.Helper()
	ctx := e.t.Context()
	e.must(e.store.SetEnrolment(ctx, e.enrolment()))
	in, doc := e.doc(1, e.a)
	e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{Replaces: replacedHash}))
	e.hash = doc.Hash()
	e.must(e.store.KeepConfirmed(ctx, e.hash))
	for _, n := range []string{"1", "2"} {
		in, v := e.rec(n)
		e.must(e.store.KeepRecord(ctx, in, v))
	}
	e.must(e.store.SetTimeMark(ctx, nowUnix))
	e.must(e.store.RecordSync(ctx, nowUnix-5))
	e.must(e.store.SetFirstSyncApply(ctx, now))
	e.must(e.store.SetAccounts(ctx, accountsRecord))
}

func (e *env) staging() verify.Applying {
	e.t.Helper()
	in, doc := e.docAfter(2, e.hash, 1, e.a)
	return verify.Applying{Signed: in, Doc: doc, Generation: "apply-2"}
}

func (e *env) path(name string) string { return filepath.Join(e.dir, name) }

func (e *env) write(name string, b []byte) {
	e.t.Helper()
	e.must(os.WriteFile(e.path(name), b, 0o600))
}

func (e *env) read(name string) []byte {
	e.t.Helper()
	b, err := os.ReadFile(e.path(name))
	e.must(err)
	return b
}

func (e *env) snapshot() map[string]string {
	e.t.Helper()
	out := map[string]string{}
	e.must(filepath.WalkDir(e.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a fixture of this test's own directory
		rel, _ := filepath.Rel(e.dir, p)
		out[rel] = string(b)
		return err
	}))
	return out
}
