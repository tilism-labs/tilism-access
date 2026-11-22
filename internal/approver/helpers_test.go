package approver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var epoch = time.Unix(1_800_000_000, 0)

func idN(n int) string { return fmt.Sprintf("%032x", n) }

func reqN(n int, ts time.Time) agentdoc.Request {
	return agentdoc.Request{ID: idN(n), TS: tsOf(ts)}
}

const (
	tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	reqID  = "0123456789abcdef0123456789abcdef"
)

func signerN(n int) ssh.Signer {
	s, err := ssh.NewSignerFromKey(keyN(n))
	if err != nil {
		panic(err)
	}
	return s
}

func keyN(n int) ed25519.PrivateKey {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess approver test key "), uint32(n))) //nolint:gosec // n is a small test number
	return ed25519.NewKeyFromSeed(seed[:])
}

func keyLine(n int) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signerN(n).PublicKey())))
}

func entries[V any](pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func baseDoc() policydoc.Doc {
	return policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: epoch.Unix() + 7200,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(6), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		Hosts:          entries(policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}}),
		Agents:         entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(1)}}),
		Delegations: entries(policydoc.Entry[policydoc.Delegation]{Name: "ops", Value: policydoc.Delegation{
			Keys: policydoc.NewList(keyLine(3)), Quorum: 1, Expires: epoch.Unix() + 9000,
			Scope: policydoc.Scope{Hosts: policydoc.NewList("s1"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"), MaxTTL: 3600},
		}}),
	}
}

func chain(t *testing.T, edits ...func(*policydoc.Doc)) []policydoc.Signed {
	t.Helper()
	d := baseDoc()
	out := make([]policydoc.Signed, 0, len(edits))
	for i, edit := range edits {
		edit(&d)
		d.Version = uint64(i + 1)
		if i > 0 {
			d.Previous = policydoc.Hash(out[i-1].Doc)
		}
		raw, err := policydoc.Encode(&d)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(signerN(6), policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}})
	}
	return out
}

func unchanged(*policydoc.Doc) {}

func anchorOf(docs []policydoc.Signed) policydoc.Anchor {
	return policydoc.Anchor{Keys: []string{keyLine(6)}, Threshold: 1, Version: 1, Hash: policydoc.Hash(docs[0].Doc)}
}

type coordinator struct{ docs []policydoc.Signed }

func (c *coordinator) fetch(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
	if version < 1 || version > uint64(len(c.docs)) {
		return policydoc.Signed{}, false, nil
	}
	return c.docs[version-1], true, nil
}

func seed(t *testing.T, anchor policydoc.Anchor) string {
	t.Helper()
	dir := t.TempDir()
	seedIn(t, dir, anchor)
	return dir
}

func seedIn(t *testing.T, dir string, anchor policydoc.Anchor) {
	t.Helper()
	if err := followerstore.New(filepath.Join(dir, headName)).WriteAnchor(t.Context(), anchor); err != nil {
		t.Fatal(err)
	}
}

func openState(t *testing.T, dir string, c *coordinator, at time.Time) *State {
	t.Helper()
	return openStateWith(t, dir, newVerifier(t), c, at)
}

func openStateWith(t *testing.T, dir string, v sigdoc.Verifier, c *coordinator, at time.Time) *State {
	t.Helper()
	s, err := Open(t.Context(), dir, v, c.fetch, at)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func scratchDir(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	dir, err := os.MkdirTemp(parent, "approver-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // dir is the directory MkdirTemp just made
	return dir
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	scratch := scratchDir(t)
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

func request(t *testing.T, ts time.Time, ttl uint64) agentdoc.Request {
	t.Helper()
	raw, err := canon.Encode(agentdoc.Request{
		Account: "deploy", Agent: "agent-m", Host: "s1", ID: reqID, Reason: "rotate the logs of s1", Tenant: tenant,
		TS: uint64(ts.Unix()), TTL: ttl, //nolint:gosec // a fixed positive time
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := agentdoc.DecodeRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func certFor(t *testing.T, d policydoc.Doc, req agentdoc.Request, at time.Time) []byte {
	t.Helper()
	cert, err := approval.Build(d, tenant, signerN(3).PublicKey(), req, at)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := cert.SignCert(rand.Reader, signerN(3)); err != nil {
		t.Fatal(err)
	}
	return cert.Marshal()
}
