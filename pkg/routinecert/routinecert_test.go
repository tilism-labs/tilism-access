package routinecert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var issued = time.Unix(1_800_000_000, 0)

const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"

func signerN(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess routinecert test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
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

func head() policydoc.Doc {
	d := policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: 2_000_000_000,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(5), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		RoutineCA:      keyLine(3), RoutineCAOperator: names.OperatorCustomer,
		Hosts: entries(
			policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}},
			policydoc.Entry[policydoc.Host]{Name: "s2", Value: policydoc.Host{Target: "aaraj@s2.example.test"}},
		),
		Agents: entries(
			policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(1), From: "192.0.2.4/31,198.51.100.7"}},
			policydoc.Entry[policydoc.Agent]{Name: "agent-n", Value: policydoc.Agent{Key: keyLine(2)}},
		),
		Roles: entries(policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}}),
		Grants: policydoc.NewList(
			policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 1800},
			policydoc.Grant{Who: "agent-n", As: "root", On: "s1", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/id")},
		),
	}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		panic(err)
	}
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		panic(err)
	}
	return draft.DraftDoc()
}

func ask() agentdoc.Ask {
	raw, err := canon.Encode(agentdoc.Ask{
		Account: "deploy", Agent: "agent-m", Host: "s1", ID: "0123456789abcdef0123456789abcdef",
		Tenant: tenant, TS: uint64(issued.Unix()), TTL: 1800, //nolint:gosec // a fixed positive time
	})
	if err != nil {
		panic(err)
	}
	a, err := agentdoc.DecodeAsk(raw)
	if err != nil {
		panic(err)
	}
	return a
}

func envelopeAsk() agentdoc.Ask {
	a := ask()
	a.Agent, a.Account, a.Command, a.TTL = "agent-n", "root", "/usr/bin/id", 600
	return a
}

func signedBy(t *testing.T, d policydoc.Doc, a agentdoc.Ask, signer ssh.Signer) *ssh.Certificate {
	t.Helper()
	cert, err := Build(d, tenant, a, issued)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	return cert
}

func signed(t *testing.T, a agentdoc.Ask, n int) *ssh.Certificate {
	t.Helper()
	return signedBy(t, head(), a, signerN(n))
}

func headEndingAt(at int64) policydoc.Doc {
	d := head()
	d.Expires = at
	return d
}

// rsaKey is made once, because generating it is slow, and it is a test key that nothing trusts.
var rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func rsaSigner(alg string) ssh.Signer {
	base, err := ssh.NewSignerFromKey(rsaKey())
	if err != nil {
		panic(err)
	}
	algSigner, ok := base.(ssh.AlgorithmSigner)
	if !ok {
		panic("an RSA signer is an AlgorithmSigner")
	}
	s, err := ssh.NewSignerWithAlgorithms(algSigner, []string{alg})
	if err != nil {
		panic(err)
	}
	return s
}

func TestCheckAcceptsTheCertificateThatBuildMakes(t *testing.T) {
	for _, row := range []struct {
		name      string
		ask       agentdoc.Ask
		at        time.Duration
		agentKey  int
		principal string
		critical  map[string]string
		ends      int64
	}{
		{"a routine login of an agent that has a source address", ask(), 5 * time.Second, 1, "deploy@s1",
			map[string]string{"source-address": "192.0.2.4/31,198.51.100.7"}, issued.Unix() + 1800},
		{"an envelope's root command, for an agent with no source address", envelopeAsk(), 5 * time.Second, 2, "root@s1",
			map[string]string{"force-command": "/usr/bin/id"}, issued.Unix() + 600},
		// The coordinator keeps a job for 330 seconds, so a stored certificate can arrive that long after its issue.
		{"a stored certificate that a retry gets 330 seconds after its issue", ask(), 330 * time.Second, 1, "deploy@s1",
			map[string]string{"source-address": "192.0.2.4/31,198.51.100.7"}, issued.Unix() + 1800},
	} {
		t.Run(row.name, func(t *testing.T) {
			cert := signed(t, row.ask, 3)
			if err := Check(head(), tenant, row.ask, cert, issued.Add(row.at)); err != nil {
				t.Fatalf("Check = %v; want nil", err)
			}
			ok := cert.CertType == ssh.UserCert && cert.Serial == 0x0123456789abcdef && cert.KeyId == row.ask.Agent &&
				strings.Join(cert.ValidPrincipals, ",") == row.principal && bytes.Equal(cert.Key.Marshal(), signerN(row.agentKey).PublicKey().Marshal()) &&
				cert.ValidAfter == uint64(issued.Unix()-60) && cert.ValidBefore == uint64(row.ends) && //nolint:gosec // fixed positive times
				maps.Equal(cert.CriticalOptions, row.critical) && maps.Equal(cert.Extensions, map[string]string{"permit-pty": ""})
			if !ok {
				t.Errorf("the certificate is not the one that the rule gives: %+v", cert)
			}
		})
	}
}

func TestBuildEndsTheCertificateNoLaterThanTheHead(t *testing.T) {
	for _, row := range []struct {
		name    string
		expires int64
		ends    int64
	}{
		{"a head that ends 600 seconds after the issue, inside the ask's 1,800", issued.Unix() + 600, issued.Unix() + 600},
		{"a head that ends 1 second after the issue", issued.Unix() + 1, issued.Unix() + 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := headEndingAt(row.expires)
			cert := signedBy(t, d, ask(), signerN(3))
			if cert.ValidBefore != uint64(row.ends) { //nolint:gosec // fixed positive time
				t.Errorf("valid_before = %d; want %d", cert.ValidBefore, row.ends)
			}
			if err := Check(d, tenant, ask(), cert, issued); err != nil {
				t.Errorf("Check = %v; want nil", err)
			}
		})
	}
}

func TestBuildRefusesAnAskThatThePolicyDoesNotCover(t *testing.T) {
	noAgent := head()
	noAgent.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-x", As: "deploy", On: "s1", TTL: 1800})
	unlisted := envelopeAsk()
	unlisted.Command = "/bin/sh"
	agentX := ask()
	agentX.Agent = "agent-x"
	for _, row := range []struct {
		name string
		d    policydoc.Doc
		ask  agentdoc.Ask
		is   error
	}{
		{"an envelope ask for a command that the grant does not list", head(), unlisted, policydoc.ErrScope},
		{"a grant of an agent that the policy does not have", noAgent, agentX, ErrInvalid},
		{"a head whose expires is the issue time", headEndingAt(issued.Unix()), ask(), policydoc.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := Build(row.d, tenant, row.ask, issued); !errors.Is(err, row.is) {
				t.Errorf("Build error = %v; want %v", err, row.is)
			}
		})
	}
}

func TestCheckRefusesACertificateThatTheRoutineCADidNotMakeForTheAsk(t *testing.T) {
	noCA := head()
	noCA.RoutineCA = ""
	otherID := ask()
	otherID.ID = "fedcba9876543210fedcba9876543210"
	noGrant := head()
	noGrant.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-n", As: "root", On: "s1", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/id")})
	shortHead := headEndingAt(issued.Unix() + 600)
	shortAsk := ask()
	shortAsk.TTL = policydoc.MinTTL
	ended := func(t *testing.T, _ *ssh.Certificate) *ssh.Certificate {
		t.Helper()
		cert, err := Build(head(), tenant, shortAsk, issued.Add(-3*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.SignCert(rand.Reader, signerN(3)); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	for _, row := range []struct {
		name   string
		d      policydoc.Doc
		signer int
		check  agentdoc.Ask
		post   func(*testing.T, *ssh.Certificate) *ssh.Certificate
		is     error
	}{
		{"a certificate that another key signed", head(), 4, ask(), nil, ErrUntrustedKey},
		{"a head that has no routine CA", noCA, 3, ask(), nil, ErrUntrustedKey},
		{"a certificate made for another ask", head(), 3, otherID, nil, ErrInvalid},
		{"a certificate with no signing key", head(), 3, ask(), func(_ *testing.T, c *ssh.Certificate) *ssh.Certificate { c.SignatureKey = nil; return c }, ErrInvalid},
		{"a certificate whose signature does not verify", head(), 3, ask(), func(_ *testing.T, c *ssh.Certificate) *ssh.Certificate {
			c.Signature.Blob[0] ^= 0xff
			return c
		}, ErrInvalid},
		{"a certificate that ended before the check", head(), 3, shortAsk, ended, ErrInvalid},
		{"a head whose grants no longer cover the ask", noGrant, 3, ask(), nil, policydoc.ErrScope},
		{"a certificate that ends after the head that checks it", shortHead, 3, ask(), nil, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			cert := signed(t, ask(), row.signer)
			if row.post != nil {
				cert = row.post(t, cert)
			}
			if err := Check(row.d, tenant, row.check, cert, issued.Add(5*time.Second)); !errors.Is(err, row.is) {
				t.Errorf("Check error = %v; want %v", err, row.is)
			}
		})
	}
}

// TestCheckHoldsAnRSARoutineCAToSHA2 signs with an RSA routine_ca in each of its signature algorithms. A host refuses
// `ssh-rsa`, which is SHA-1, so a certificate that Check let through would fail at the host.
func TestCheckHoldsAnRSARoutineCAToSHA2(t *testing.T) {
	d := head()
	d.RoutineCA = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaSigner(ssh.KeyAlgoRSASHA256).PublicKey())))
	for _, row := range []struct {
		alg string
		ok  bool
	}{
		{ssh.KeyAlgoRSASHA256, true},
		{ssh.KeyAlgoRSASHA512, true},
		{ssh.KeyAlgoRSA, false},
	} {
		t.Run(row.alg, func(t *testing.T) {
			err := Check(d, tenant, ask(), signedBy(t, d, ask(), rsaSigner(row.alg)), issued.Add(5*time.Second))
			if row.ok && err != nil || !row.ok && !errors.Is(err, ErrInvalid) {
				t.Errorf("Check error = %v; want ok %v", err, row.ok)
			}
		})
	}
}
