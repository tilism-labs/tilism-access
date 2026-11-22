package approval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var issued = time.Unix(1_800_000_000, 0)

const (
	tenant      = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	otherTenant = "7d6e5f40-1b2c-4d3e-8f90-a1b2c3d4e5f6"
)

func signerN(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess approval test key "), uint32(n))) //nolint:gosec // n is a small test number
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
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(6), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		Hosts: entries(
			policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}},
			policydoc.Entry[policydoc.Host]{Name: "s2", Value: policydoc.Host{Target: "aaraj@s2.example.test"}},
		),
		Agents: entries(
			policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(1), From: "192.0.2.4/31,198.51.100.7"}},
			policydoc.Entry[policydoc.Agent]{Name: "agent-n", Value: policydoc.Agent{Key: keyLine(2)}},
		),
		Delegations: entries(policydoc.Entry[policydoc.Delegation]{Name: "ops", Value: policydoc.Delegation{
			Keys: policydoc.NewList(keyLine(3), keyLine(4)), Quorum: 1, Expires: issued.Unix() + 3600,
			Scope: policydoc.Scope{
				Hosts: policydoc.NewList("s1"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy", "root"),
				MaxTTL: 3600,
			},
		}}),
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

func headEndingAt(at int64) policydoc.Doc {
	d := head()
	d.Expires = at
	return d
}

func request() agentdoc.Request {
	raw, err := canon.Encode(agentdoc.Request{
		Account: "deploy", Agent: "agent-m", Host: "s1", ID: "0123456789abcdef0123456789abcdef",
		Reason: "rotate the logs of s1", Tenant: tenant, TS: uint64(issued.Unix()), TTL: 1800, //nolint:gosec // a fixed positive time
	})
	if err != nil {
		panic(err)
	}
	req, err := agentdoc.DecodeRequest(raw)
	if err != nil {
		panic(err)
	}
	return req
}

func signed(t *testing.T, req agentdoc.Request, edit func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	cert, err := Build(head(), tenant, signerN(3).PublicKey(), req, issued)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if edit != nil {
		edit(cert)
	}
	if err := cert.SignCert(rand.Reader, signerN(3)); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckAcceptsTheCertificateThatBuildMakes(t *testing.T) {
	root := request()
	root.Agent, root.Account, root.Command, root.TTL = "agent-n", "root", "/usr/bin/id", 600
	toTheEnd := request()
	toTheEnd.TTL = 3600
	for _, row := range []struct {
		name      string
		req       agentdoc.Request
		agentKey  int
		principal string
		critical  map[string]string
		ends      int64
	}{
		{"a login of an agent that has a source address", request(), 1, "deploy@s1",
			map[string]string{"source-address": "192.0.2.4/31,198.51.100.7"}, issued.Unix() + 1800},
		{"a root login that forces a command, for an agent with no source address", root, 2, "root@s1",
			map[string]string{"force-command": "/usr/bin/id"}, issued.Unix() + 600},
		{"a life that ends when the delegation does", toTheEnd, 1, "deploy@s1",
			map[string]string{"source-address": "192.0.2.4/31,198.51.100.7"}, issued.Unix() + 3600},
	} {
		t.Run(row.name, func(t *testing.T) {
			cert := signed(t, row.req, nil)
			if err := CheckDelegateCert(head(), tenant, "ops", row.req, cert, issued.Add(5*time.Second)); err != nil {
				t.Fatalf("CheckDelegateCert = %v; want nil", err)
			}
			ok := cert.CertType == ssh.UserCert && cert.Serial == 0x0123456789abcdef && cert.KeyId == row.req.Agent &&
				strings.Join(cert.ValidPrincipals, ",") == row.principal && bytes.Equal(cert.Key.Marshal(), signerN(row.agentKey).PublicKey().Marshal()) &&
				cert.ValidAfter == uint64(issued.Unix()-60) && cert.ValidBefore == uint64(row.ends) && //nolint:gosec // fixed positive times
				maps.Equal(cert.CriticalOptions, row.critical) && maps.Equal(cert.Extensions, map[string]string{"permit-pty": ""})
			if !ok {
				t.Errorf("the certificate is not the one that the rule gives: %+v", cert)
			}
		})
	}
}

func TestBuildRefusesARequestTheDelegationCannotApprove(t *testing.T) {
	with := func(edit func(*agentdoc.Request)) agentdoc.Request {
		r := request()
		edit(&r)
		return r
	}
	endsSoon := head()
	endsSoon.Delegations = entries(policydoc.Entry[policydoc.Delegation]{Name: "ops", Value: policydoc.Delegation{
		Keys: policydoc.NewList(keyLine(3)), Quorum: 1, Expires: issued.Unix() + 1000,
		Scope: policydoc.Scope{Hosts: policydoc.NewList("s1"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy")},
	}})
	for _, row := range []struct {
		name   string
		d      policydoc.Doc
		signer int
		req    agentdoc.Request
		at     time.Time
		is     error
	}{
		{"a signing key that no delegation lists", head(), 5, request(), issued, ErrUntrustedKey},
		{"a lifetime that ends after the delegation does", endsSoon, 3, with(func(r *agentdoc.Request) { r.TTL = 1001 }), issued, policydoc.ErrScope},
		// 2^55 seconds is a multiple of 2^64 nanoseconds, so this lifetime wraps to 1800 seconds, which the scope allows.
		{"a lifetime whose multiplication would wrap", head(), 3, with(func(r *agentdoc.Request) { r.TTL = 1<<55 + 1800 }), issued, policydoc.ErrScope},
		{"a request ID whose first 8 bytes are 0", head(), 3, with(func(r *agentdoc.Request) { r.ID = "0000000000000000ffffffffffffffff" }), issued, ErrInvalid},
		{"a request ID of 33 digits", head(), 3, with(func(r *agentdoc.Request) { r.ID += "a" }), issued, ErrInvalid},
		{"a request ID in upper case", head(), 3, with(func(r *agentdoc.Request) { r.ID = strings.ToUpper(r.ID) }), issued, ErrInvalid},
		{"a request that names another tenant's ID", head(), 3, with(func(r *agentdoc.Request) { r.Tenant = otherTenant }), issued, ErrInvalid},
		{"a clock before 1970", head(), 3, request(), time.Unix(30, 0), ErrInvalid},
		{"a head that ends when the certificate is issued", headEndingAt(issued.Unix()), 3, request(), issued, policydoc.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := Build(row.d, tenant, signerN(row.signer).PublicKey(), row.req, row.at); !errors.Is(err, row.is) {
				t.Errorf("Build error = %v; want %v", err, row.is)
			}
		})
	}
}

func TestCheckDelegateCertRefusesACertificateBuildWouldNotMake(t *testing.T) {
	for _, row := range []struct {
		name   string
		edit   func(*ssh.Certificate)
		post   func(*ssh.Certificate) *ssh.Certificate
		tweak  func(*agentdoc.Request)
		at     time.Time
		caller string
		is     error
		also   error
	}{
		{name: "a permit-port-forwarding extension", edit: func(c *ssh.Certificate) { c.Extensions["permit-port-forwarding"] = "" }},
		{name: "a critical option that the rule does not give", edit: func(c *ssh.Certificate) { c.CriticalOptions["verify-required"] = "" }},
		{name: "a source address wider than the agent's", edit: func(c *ssh.Certificate) { c.CriticalOptions["source-address"] = "0.0.0.0/0" }},
		{name: "a second principal, for another account", edit: func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "root@s1") }},
		{name: "the key of another agent", edit: func(c *ssh.Certificate) { c.Key = signerN(2).PublicKey() }},
		{name: "the name of another agent as key ID", edit: func(c *ssh.Certificate) { c.KeyId = "agent-n" }},
		{name: "another serial", edit: func(c *ssh.Certificate) { c.Serial++ }},
		{name: "a host certificate", edit: func(c *ssh.Certificate) { c.CertType = ssh.HostCert }},
		{name: "a life that passes the delegation's end", edit: func(c *ssh.Certificate) { c.ValidBefore = uint64(issued.Unix() + 3601) }}, //nolint:gosec // fixed positive time
		{name: "a reserved field", edit: func(c *ssh.Certificate) { c.Reserved = []byte{1} }},
		{
			name: "a valid_after more than the skew ahead of the clock",
			edit: func(c *ssh.Certificate) { c.ValidAfter += 31; c.ValidBefore += 31 }, at: issued, also: agentdoc.ErrWindow,
		},
		{name: "a signature that does not verify", post: func(c *ssh.Certificate) *ssh.Certificate { c.Nonce[0] ^= 1; return c }},
		{name: "a certificate that has ended", tweak: func(r *agentdoc.Request) { r.TTL = 60 }, at: issued.Add(61 * time.Second)},
		{name: "a caller that is not the delegation of the signing key", caller: "other", is: ErrUntrustedKey},
		{name: "no certificate", post: func(*ssh.Certificate) *ssh.Certificate { return nil }},
		{name: "a certificate with no key", post: func(c *ssh.Certificate) *ssh.Certificate { c.Key = nil; return c }},
		{name: "a certificate with no signing key", post: func(c *ssh.Certificate) *ssh.Certificate { c.SignatureKey = nil; return c }},
		{name: "a certificate with no signature", post: func(c *ssh.Certificate) *ssh.Certificate { c.Signature = nil; return c }},
	} {
		t.Run(row.name, func(t *testing.T) {
			req := request()
			if row.tweak != nil {
				row.tweak(&req)
			}
			cert := signed(t, req, row.edit)
			if row.post != nil {
				cert = row.post(cert)
			}
			at, caller, is := row.at, row.caller, row.is
			if at.IsZero() {
				at = issued.Add(5 * time.Second)
			}
			if caller == "" {
				caller = "ops"
			}
			if is == nil {
				is = ErrInvalid
			}
			err := CheckDelegateCert(head(), tenant, caller, req, cert, at)
			if !errors.Is(err, is) || row.also != nil && !errors.Is(err, row.also) {
				t.Errorf("CheckDelegateCert error = %v; want %v and %v", err, is, row.also)
			}
		})
	}
}
