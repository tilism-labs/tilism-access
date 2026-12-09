package join

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	tenantID    = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	otherTenant = "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	serviceURL  = "https://coordinator.example.test"
	servicePin  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	agentName   = "agent-m"
	headVersion = 3
)

const frozenTS = 1_700_000_000

var frozen = time.Unix(frozenTS, 0)

var testAccount = keys.Account{Tenant: tenantID, URL: serviceURL, Pin: servicePin}

func edSigner(t testing.TB, n byte) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readSigner(t testing.TB, n byte) ssh.Signer {
	t.Helper()
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{n}, 48))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var rsaKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

func agentKeys(t testing.TB) map[string]ssh.Signer {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsaKey()
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]ssh.Signer{"ed25519": edSigner(t, 9), "ecdsa": ecSigner, "rsa": rsaSigner}
}

// newVerifier is the OpenSSH verifier of the build image, with the scratch directory that it accepts, which t.TempDir is
// not. Outside the image the test is skipped and inside it the test fails, so that a change to the container cannot drop
// these tests unnoticed.
func newVerifier(t testing.TB) sigdoc.Verifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "join-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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

func headOf(t testing.TB, v sigdoc.Verifier, admin ssh.Signer, tenant string) policydoc.Parsed {
	t.Helper()
	seal, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return headWith(t, v, admin, tenant, policydoc.ReadKey{
		Key: keyLine(macReadKey(t).PublicKey()), Device: "mac", SealKey: base64.StdEncoding.EncodeToString(seal.PublicKey().Bytes()),
	})
}

func macReadKey(t testing.TB) ssh.Signer { return readSigner(t, 0x52) }

func headWith(t testing.TB, v sigdoc.Verifier, admin ssh.Signer, tenant string, reads ...policydoc.ReadKey) policydoc.Parsed {
	t.Helper()
	admins := []policydoc.AdminKey{{Key: keyLine(admin.PublicKey()), Label: "mac", Kind: "software"}}
	for i, r := range reads {
		if r.Device != "mac" {
			admins = append(admins, policydoc.AdminKey{Key: keyLine(edSigner(t, 0x60+byte(i)).PublicKey()), Label: r.Device, Kind: "software"})
		}
	}
	doc := policydoc.Doc{
		Tenant: tenant, Version: headVersion, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: frozen.Unix() + 7200,
		AdminKeys: policydoc.NewList(admins...), AdminThreshold: 1, ReadKeys: policydoc.NewList(reads...),
	}
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(admin, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := v.VerifyAll(t.Context(), []ssh.PublicKey{admin.PublicKey()}, policydoc.Namespace, raw, [][]byte{sig}, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policydoc.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func randomOf(seed byte) *bytes.Reader {
	return bytes.NewReader(append(bytes.Repeat([]byte{0x1f}, 16), bytes.Repeat([]byte{seed}, ed25519.SeedSize)...))
}

func newPending(t testing.TB, h policydoc.Parsed, seed byte) *Pending {
	t.Helper()
	p, err := NewInvite(randomOf(seed), frozen, tenantID, agentName, h)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func storedInvite(t testing.TB, p *Pending, admin ssh.Signer, join *commonv1.Entry) *ownerv1.StoredInvite {
	t.Helper()
	namespace := agentdoc.NamespaceInvite
	if p.flow == agentdoc.FlowDeviceInvite {
		namespace = agentdoc.NamespaceDeviceInvite
	}
	sig, err := sshsig.Sign(admin, namespace, p.Document())
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.StoredInvite{
		Invite: &commonv1.Signed{Payload: p.Document(), Sig: sig},
		State:  ownerv1.InviteState_INVITE_STATE_OPEN,
		Join:   join,
		Seal:   p.Seal(),
	}
}

func matchedBy(t testing.TB, j *Joined, device string, agent ssh.PublicKey, at time.Time) Matched {
	t.Helper()
	nonce := bytes.Repeat([]byte{0x44}, agentdoc.NonceSize)
	expected, err := j.Expect(device, nonce)
	if err != nil {
		t.Fatal(err)
	}
	code, err := agentdoc.InviteCode(tenantID, strings.Repeat("1f", 16), device, agent, nonce)
	if err != nil {
		t.Fatal(err)
	}
	m, err := expected.Match([]byte(code), at)
	if err != nil {
		t.Fatalf("the code that the machine computes was refused: %v", err)
	}
	return m
}

func joinEntry(t testing.TB, tok Token, agent ssh.Signer) *commonv1.Entry {
	t.Helper()
	doc, err := tok.NewJoin(agent.PublicKey(), frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := tok.SignJoin(doc, agent)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: doc, Sigs: sigs}
}
