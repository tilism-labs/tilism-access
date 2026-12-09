package tie

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func keyLine(t testing.TB, n int) string {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess signer batch test key " + strconv.Itoa(n)))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func p384Line(n int) string {
	s := sshsigtest.P384("tlmaccess signer batch test p384 key " + strconv.Itoa(n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

const (
	tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
)

func policyDoc(t testing.TB, tenant string, v uint64) policydoc.Doc {
	t.Helper()
	d := policydoc.Doc{
		Tenant: tenant, Version: v, Expires: 2_000_000_000,
		AdminKeys:      canon.NewList(policydoc.AdminKey{Key: keyLine(t, 1), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
	}
	if v > 1 {
		d.Previous = policydoc.Hash([]byte("the earlier policy"))
	}
	hosts, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "s1"}, policydoc.Entry[policydoc.Host]{Name: "s2"}, policydoc.Entry[policydoc.Host]{Name: "s3"})
	if err != nil {
		t.Fatal(err)
	}
	d.Hosts = hosts
	return d
}
