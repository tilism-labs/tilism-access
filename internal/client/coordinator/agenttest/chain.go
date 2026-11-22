package agenttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Key is a key of a test. It signs only through a [Chain], and no exported name of this package hands out the signer, so that
// a test cannot sign unregistered bytes with it.
type Key struct{ signer ssh.Signer }

func NewKey(t testing.TB) Key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return Key{s}
}

func (k Key) Public() ssh.PublicKey { return k.signer.PublicKey() }

func Line(pub ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) }

// Chain is the owner's side of a test: a policy of 1 version that an admin key of the owner signed, and the certificates that
// approve an agent's request under it. Nothing in it is a real key.
type Chain struct {
	Admin Key

	doc   policydoc.Doc
	entry *commonv1.Entry
}

// NewChain signs doc as version 1 of the owner's policy under a new admin key, which it sets as the policy's only one with a
// threshold of 1.
func NewChain(t testing.TB, doc policydoc.Doc) *Chain {
	t.Helper()
	admin := NewKey(t)
	doc.Version = 1
	doc.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: Line(admin.Public()), Label: "laptop", Kind: "software"})
	doc.AdminThreshold = 1
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(admin.signer, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &Chain{Admin: admin, doc: doc, entry: &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}}
}

func (c *Chain) Head() policydoc.Doc { return c.doc }

func (c *Chain) Versions() map[uint64]*commonv1.Entry { return map[uint64]*commonv1.Entry{1: c.entry} }

func (c *Chain) Anchor() (version uint64, hash string) { return 1, policydoc.Hash(c.entry.GetObject()) }

// Cert is the certificate for req, issued at issued and signed by by: the admin key for an approval, a delegate's key for a
// delegation, and any other key for a certificate that no policy accepts.
func (c *Chain) Cert(t testing.TB, by Key, req agentdoc.Request, issued time.Time) *ssh.Certificate {
	t.Helper()
	return c.Tweaked(t, by, req, issued, func(*ssh.Certificate) {})
}

// Tweaked is [Chain.Cert] after edit has changed the certificate, so that a test can make one that no builder makes. The
// signature is made over what edit leaves.
func (c *Chain) Tweaked(t testing.TB, by Key, req agentdoc.Request, issued time.Time, edit func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	cert, err := approval.BuildOwner(c.doc, c.doc.Tenant, c.Admin.Public(), req, issued)
	if err != nil {
		t.Fatalf("BuildOwner: %v", err)
	}
	edit(cert)
	if err := cert.SignCert(rand.Reader, by.signer); err != nil {
		t.Fatal(err)
	}
	return cert
}
