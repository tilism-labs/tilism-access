package recovery

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	tenantID    = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	frozenTS    = 1_700_000_000
	liveExpires = frozenTS + 7200
)

var frozen = time.Unix(frozenTS, 0)

func signer(t testing.TB, n uint32) ssh.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint32(seed, n)
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readSigner(n int) ssh.Signer {
	return sshsigtest.P384(fmt.Sprint("tlmaccess recovery read key ", n))
}

func lineOf(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func newVerifier(t testing.TB) sigdoc.Verifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "recovery-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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

type people struct {
	phone, laptop, tablet, laptopRead, phoneRead, botA, botB, botC ssh.Signer
}

func newPeople(t testing.TB) people {
	t.Helper()
	return people{
		phone: signer(t, 1), laptop: signer(t, 2), tablet: signer(t, 3), laptopRead: readSigner(4), phoneRead: readSigner(5),
		botA: signer(t, 6), botB: signer(t, 7), botC: signer(t, 8),
	}
}

func admin(s ssh.Signer, label string) policydoc.AdminKey {
	return policydoc.AdminKey{Key: lineOf(s.PublicKey()), Label: label, Kind: "software"}
}

func read(s ssh.Signer, device string) policydoc.ReadKey {
	return policydoc.ReadKey{Key: lineOf(s.PublicKey()), Device: device}
}

func (p people) first() policydoc.Doc {
	return policydoc.Doc{
		Tenant: tenantID, Version: 1, Expires: liveExpires,
		AdminKeys:      policydoc.NewList(admin(p.phone, "phone"), admin(p.laptop, "laptop")),
		AdminThreshold: 1,
		ReadKeys:       policydoc.NewList(read(p.phoneRead, "phone")),
	}
}

type version struct {
	edit func(*policydoc.Doc)
	by   []ssh.Signer
}

type chain struct {
	docs   []policydoc.Signed
	drafts []policydoc.Doc
	by     [][]ssh.Signer
	serve  func(version uint64) (policydoc.Signed, bool, error)
}

func newChain(t testing.TB, first policydoc.Doc, firstBy []ssh.Signer, steps ...version) *chain {
	t.Helper()
	c := &chain{}
	c.add(t, first, firstBy)
	for _, s := range steps {
		next := c.drafts[len(c.drafts)-1]
		next.Version++
		next.Previous = policydoc.Hash(c.docs[len(c.docs)-1].Doc)
		s.edit(&next)
		c.add(t, next, s.by)
	}
	return c
}

func (c *chain) add(t testing.TB, doc policydoc.Doc, by []ssh.Signer) {
	t.Helper()
	c.drafts = append(c.drafts, doc)
	c.docs = append(c.docs, signDoc(t, doc, by...))
	c.by = append(c.by, by)
}

func signDoc(t testing.TB, doc policydoc.Doc, by ...ssh.Signer) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	s := policydoc.Signed{Doc: raw}
	for _, signer := range by {
		sig, err := sshsig.Sign(signer, policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		s.Sigs = append(s.Sigs, sig)
	}
	return s
}

func (c *chain) fetch(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
	if c.serve != nil {
		return c.serve(version)
	}
	s, ok := c.doc(version)
	return s, ok, nil
}

func (c *chain) doc(version uint64) (policydoc.Signed, bool) {
	if version < 1 || version > uint64(len(c.docs)) {
		return policydoc.Signed{}, false
	}
	return c.docs[version-1], true
}

func (c *chain) list(t testing.TB, by ssh.Signer, version int) *commonv1.Entry {
	t.Helper()
	raw, err := policydoc.EncodeKeyList(policydoc.NewKeyList(c.drafts[version-1], policydoc.Hash(c.docs[version-1].Doc)))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(by, policydoc.KeyListNamespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
}

func (c *chain) head(t testing.TB, v sigdoc.Verifier, version int) policydoc.Parsed {
	t.Helper()
	keys := make([]ssh.PublicKey, len(c.by[version-1]))
	for i, s := range c.by[version-1] {
		keys[i] = s.PublicKey()
	}
	s := c.docs[version-1]
	verified, err := v.VerifyAll(t.Context(), keys, policydoc.Namespace, s.Doc, s.Sigs, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policydoc.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
