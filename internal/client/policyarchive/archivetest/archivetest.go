// Package archivetest builds chains of policy documents for the tests of the policy archive and of the activity-log check that
// reads it. The documents are valid and linked by `previous`, and nobody signed them, because the archive never checks a
// signature itself.
package archivetest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"maps"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Version is 1 version of a chain. Every seed must differ from every other in the version, and from [AdminSeed].
type Version struct {
	Agents   map[string]byte
	CA       byte
	Customer bool
	Hosts    []string
	Covers   map[string]string
	Delegate byte
}

const AdminSeed = 250

const Tenant = "00000000-0000-4000-8000-00000000000b"

const farFuture = 4_102_444_800

// Sign is the SSH signature of payload in namespace by the key with seed n. It hands out signatures and never the signer,
// so no signer leaves the gate.
func Sign(tb testing.TB, n byte, namespace string, payload []byte) []byte {
	tb.Helper()
	return signWith(tb, signer(tb, n), namespace, payload)
}

func ReportSign(tb testing.TB, n byte, namespace string, payload []byte) []byte {
	tb.Helper()
	return signWith(tb, reportSigner(tb, n), namespace, payload)
}

func signWith(tb testing.TB, s ssh.Signer, namespace string, payload []byte) []byte {
	tb.Helper()
	sig, err := sshsig.Sign(s, namespace, payload)
	if err != nil {
		tb.Fatal(err)
	}
	return sig
}

func PublicKey(tb testing.TB, n byte) ssh.PublicKey {
	tb.Helper()
	return signer(tb, n).PublicKey()
}

func ReportPublicKey(tb testing.TB, n byte) ssh.PublicKey {
	tb.Helper()
	return reportSigner(tb, n).PublicKey()
}

func signer(tb testing.TB, n byte) ssh.Signer {
	tb.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1] = n, 'k'
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func reportSigner(tb testing.TB, n byte) ssh.Signer {
	tb.Helper()
	scalar := make([]byte, 48)
	scalar[0], scalar[1], scalar[47] = n, 'r', 1
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)
	if err != nil {
		tb.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func Key(tb testing.TB, n byte) (line, fingerprint string) {
	tb.Helper()
	return lineOf(PublicKey(tb, n))
}

func ReportKey(tb testing.TB, n byte) (line, fingerprint string) {
	tb.Helper()
	return lineOf(ReportPublicKey(tb, n))
}

func lineOf(pub ssh.PublicKey) (line, fingerprint string) {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

func Chain(tb testing.TB, versions ...Version) [][]byte {
	tb.Helper()
	out := make([][]byte, 0, len(versions))
	var previous []byte
	for i, v := range versions {
		doc := document(tb, uint64(i+1), v)
		if previous != nil {
			doc.Previous = policydoc.Hash(previous)
		}
		raw, err := policydoc.Encode(&doc)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, raw)
		previous = raw
	}
	return out
}

func document(tb testing.TB, version uint64, v Version) policydoc.Doc {
	tb.Helper()
	admin, _ := Key(tb, AdminSeed)
	doc := policydoc.Doc{
		Tenant: Tenant, Version: version, Expires: farFuture,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: admin, Label: "mac", Kind: "software"}),
		AdminThreshold: 1,
		Hosts:          entries(tb, hostEntries(v.Hosts)...),
	}
	var agents []policydoc.Entry[policydoc.Agent]
	for name, seed := range v.Agents {
		line, _ := Key(tb, seed)
		agents = append(agents, policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: line}})
	}
	doc.Agents = entries(tb, agents...)
	if v.CA != 0 {
		doc.RoutineCA, _ = Key(tb, v.CA)
		if v.Customer {
			doc.RoutineCAOperator = "customer"
		}
	}
	doc.Roles, doc.Grants = rolesAndGrants(tb, v.Covers)
	if v.Delegate != 0 {
		line, _ := Key(tb, v.Delegate)
		doc.Delegations = entries(tb, policydoc.Entry[policydoc.Delegation]{Name: "delegate", Value: policydoc.Delegation{
			Keys: policydoc.NewList(line), Quorum: 1, Expires: farFuture,
			Scope: policydoc.Scope{Hosts: policydoc.NewList("*"), Kinds: policydoc.NewList("cert")},
		}})
	}
	return doc
}

func rolesAndGrants(tb testing.TB, covers map[string]string) (policydoc.Entries[policydoc.Role], policydoc.List[policydoc.Grant]) {
	tb.Helper()
	var roles []policydoc.Entry[policydoc.Role]
	var grants []policydoc.Grant
	for _, agent := range slices.Sorted(maps.Keys(covers)) {
		account := covers[agent]
		if !slices.ContainsFunc(roles, func(r policydoc.Entry[policydoc.Role]) bool { return r.Name == account }) {
			roles = append(roles, policydoc.Entry[policydoc.Role]{Name: account, Value: policydoc.Role{Account: account}})
		}
		grants = append(grants, policydoc.Grant{Who: agent, As: account, On: "*"})
	}
	return entries(tb, roles...), policydoc.NewList(grants...)
}

func hostEntries(names []string) []policydoc.Entry[policydoc.Host] {
	if len(names) == 0 {
		names = []string{"s1"}
	}
	out := make([]policydoc.Entry[policydoc.Host], 0, len(names))
	for _, n := range names {
		out = append(out, policydoc.Entry[policydoc.Host]{Name: n, Value: policydoc.Host{Target: "aaraj@" + n + ".example.test"}})
	}
	return out
}

func entries[V any](tb testing.TB, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	tb.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		tb.Fatal(err)
	}
	return e
}
