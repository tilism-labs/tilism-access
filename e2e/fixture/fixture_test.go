package fixture

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// The integration-sshd run reaches a real host only on the runner VM, so this holds each fixture to the host's own
// readers: a fixture that none accepts would otherwise fail only there, after the images are built.
func TestTheFixturesAreWhatTheHostReads(t *testing.T) {
	admin, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	const server = "integration-sshd-web"
	now := time.Now()

	raw, err := Anchor(server, admin.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if a, err := hostanchor.Decode(raw); err != nil || a.Server != server || a.Tenant != Tenant {
		t.Errorf("the anchor decodes to %+v, %v; want %s of %s", a, err, server, Tenant)
	}
	live := Coordinator{Tenant: "0b7c8e1a-2f3d-4c5b-9a6e-7d8f9a0b1c2d", URL: "https://172.30.0.1:8443", Pin: coordinatorPin}
	raw, err = AnchorAt(live, server, admin.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if a, err := hostanchor.Decode(raw); err != nil || a.Tenant != live.Tenant || a.Coordinator.URL() != live.URL || a.Coordinator.Pin().String() != live.Pin {
		t.Errorf("the anchor at a live coordinator decodes to %+v, %v; want tenant %s at %s pinned %s", a, err, live.Tenant, live.URL, live.Pin)
	}

	doc, err := Grants(server, admin, now)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, doc.Raw)
	if err != nil {
		t.Fatalf("the first document does not parse: %v", err)
	}
	grants, _ := draft.DraftGrants()
	if role, ok := grants.Roles.Get(Account); !ok || role.Account != Account || role.Sudo.Len() != 0 {
		t.Errorf("the first document's role for %s is %+v, %v; want a role with that account and no sudo, so the host makes the account", Account, role, ok)
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{admin.PublicKey()}, bundle.NamespaceGrants, doc.Raw, doc.Sig); err != nil {
		t.Errorf("the admin key's signature does not verify: %v", err)
	}
	entry, err := InboxEntry("v-test@0123abcd", doc)
	if err != nil {
		t.Fatal(err)
	}
	if env, err := wire.Parse(entry); err != nil || env.Kind != wire.KindGrants || env.Build != "v-test@0123abcd" || !bytes.Equal(env.Object, doc.Raw) {
		t.Errorf("the inbox entry reads back as %+v, %v; want the document's bytes in a grants file of that build", env, err)
	}

	principal := Principal(Account, server)
	login, err := Certificate(admin, principal, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(login.Cert)
	cert, ok := pub.(*ssh.Certificate)
	if err != nil || !ok {
		t.Fatalf("the certificate does not parse as one: %v", err)
	}
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), admin.PublicKey().Marshal()) }, Clock: func() time.Time { return now }}
	if err := checker.CheckCert(principal, cert); err != nil {
		t.Errorf("the admin certificate is refused for %s: %v", principal, err)
	}
	if err := checker.CheckCert(Principal("root", server), cert); err == nil {
		t.Error("the admin certificate is accepted for a principal it does not name")
	}

	routine, delegate, revoked := mustSigner(t), mustSigner(t), mustKey(t)
	const root = "sshdroot"
	edits := []Edit{RoutineCA(routine.PublicKey()), RootAccount(root), AdminPrincipals(root, Principal(root, server)),
		RoutinePrincipals(Account, Principal("deploy", server)), Delegated(Account, "dev", Principal("ci", server)),
		AddDelegation("dev", PolicyDelegation(server, delegate.PublicKey(), now.Add(2*time.Hour), Account)),
		BoundedLines(Account, bundle.Line{CA: "routine", Principal: Principal("bd", server)})}
	full, err := Grants(server, admin, now, edits...)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Grants(server, admin, now, slices.Concat(edits, []Edit{Follows(full, 2)})...)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Document{full, next} {
		verified, err := sshsig.Verify([]ssh.PublicKey{admin.PublicKey()}, bundle.NamespaceGrants, d.Raw, d.Sig)
		if err != nil || verified == nil {
			t.Errorf("the signature of a document does not verify: %v", err)
		}
	}
	nextDraft, err := bundle.ParseDraft(bundle.KindGrants, next.Raw)
	if err != nil {
		t.Fatalf("the second document does not parse: %v", err)
	}
	g, _ := nextDraft.DraftGrants()
	acc, _ := g.Accounts.Get(Account)
	if g.Version != 2 || g.Previous != full.Hash || g.Expires != now.Add(lifespan).Unix() || g.RootAccount != root || g.RoutineCA == "" || g.RoutineCAOperator != "" ||
		acc.RoutinePrincipals.Len() != 1 || acc.Bounded.Len() != 1 || acc.Delegated.Len() != 1 || g.Delegations.Len() != 1 {
		t.Errorf("the second document is %+v with account %+v; want version 2 after the first, with its end, a vendor-held routine CA, a root account, and 1 routine principal, bounded line and delegation", g, acc)
	}
	// A document that breaks a rule of Parse is still signed, because the host checks the signature before it reads
	// what the document says.
	for name, onRoot := range map[string]Edit{
		"a routine principal":    RoutinePrincipals(root, Principal(root, server)),
		"a routine bounded line": BoundedLines(root, bundle.Line{CA: "routine", Principal: Principal(root, server)}),
	} {
		broken, err := Unvalidated(server, admin, now, slices.Concat(edits, []Edit{onRoot})...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bundle.ParseDraft(bundle.KindGrants, broken.Raw); !errors.Is(err, bundle.ErrInvalid) {
			t.Errorf("%s on the root account parses with error %v, want %v", name, err, bundle.ErrInvalid)
		}
		if _, err := Grants(server, admin, now, slices.Concat(edits, []Edit{onRoot})...); err == nil {
			t.Errorf("Grants built a document with %s on the root account, which Parse refuses", name)
		}
	}

	rec, err := Revocation(server, admin, now, RevokeSerial(routine.PublicKey(), 8), RevokeID(routine.PublicKey(), "integration-sshd-revoked"), RevokeKey(revoked.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{admin.PublicKey()}, bundle.NamespaceRevokeOwner, rec.Raw, rec.Sig); err != nil {
		t.Errorf("the owner's signature of the record does not verify: %v", err)
	}
	recDraft, err := bundle.ParseDraft(bundle.KindRevokeOwner, rec.Raw)
	if err != nil {
		t.Fatalf("the record does not parse: %v", err)
	}
	if r, _ := recDraft.DraftRevocation(); r.Add.Len() != 3 || r.Scope != "server:"+server || r.Role != "owner" || r.Tenant != Tenant {
		t.Errorf("the record is %+v, want 3 entries for %s from the owner of the integration-sshd tenant", r, server)
	}
	recEntry, err := InboxEntry("v-test@0123abcd", rec)
	if err != nil {
		t.Fatal(err)
	}
	if env, err := wire.Parse(recEntry); err != nil || env.Kind != wire.KindRevocation || !bytes.Equal(env.Object, rec.Raw) {
		t.Errorf("the record's inbox entry reads back as %+v, %v; want its bytes in a revocation file", env, err)
	}

	window := [2]time.Time{now.Add(-time.Hour), now.Add(-time.Minute)}
	opts := []CertOption{Serial(7), KeyID("integration-sshd-seven"), Subject(revoked), Window(window[0], window[1]), Permit(PermitPty, PermitPortForwarding)}
	tuned, err := Certificate(routine, Principal(Account, server), now, opts...)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err = ssh.ParseAuthorizedKey(tuned.Cert)
	tunedCert, ok := pub.(*ssh.Certificate)
	if err != nil || !ok {
		t.Fatalf("the certificate does not parse as one: %v", err)
	}
	if tunedCert.Serial != 7 || tunedCert.KeyId != "integration-sshd-seven" || !bytes.Equal(tunedCert.Key.Marshal(), revoked.PublicKey().Marshal()) ||
		tunedCert.ValidAfter != unix(window[0]) || tunedCert.ValidBefore != unix(window[1]) ||
		len(tunedCert.Extensions) != 2 || !bytes.Equal(tunedCert.SignatureKey.Marshal(), routine.PublicKey().Marshal()) {
		t.Errorf("the certificate is %+v, want the serial, ID, key, window and extensions of its options, signed by the routine CA", tunedCert)
	}
	if private, err := ssh.ParsePrivateKey(tuned.Key); err != nil || !bytes.Equal(private.PublicKey().Marshal(), revoked.PublicKey().Marshal()) {
		t.Errorf("the login's private key is %v, %v; want the key that the certificate certifies", private, err)
	}
	if len(cert.Extensions) != 0 || cert.Serial != 0 {
		t.Errorf("a certificate with no options has serial %d and extensions %v; want none", cert.Serial, cert.Extensions)
	}
}

// A role may not name the break-glass account, so the second configuration's cannot be the owner's role account.
func TestBreakGlassBuildsBothConfigurations(t *testing.T) {
	admin, bg := mustSigner(t), mustSigner(t)
	const server, root, account = "integration-sshd-web", "sshdroot", "sshdowner"
	for _, c := range []struct {
		name  string
		edits []Edit
		want  string
	}{
		{"root", []Edit{BreakGlass("", bg.PublicKey())}, "root"},
		{"a root account", []Edit{RootAccount(root), BreakGlass(account, bg.PublicKey())}, account},
	} {
		doc, err := Grants(server, admin, time.Now(), c.edits...)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		draft, err := bundle.ParseDraft(bundle.KindGrants, doc.Raw)
		if err != nil {
			t.Errorf("%s: the document does not parse: %v", c.name, err)
			continue
		}
		g, _ := draft.DraftGrants()
		if got := render.BreakGlassAccount(g); got != c.want || g.BreakGlass.Len() != 1 || g.BreakGlass.At(0) != keyLine(bg.PublicKey()) {
			t.Errorf("%s: the keys are %v on account %q; want the 1 key on %q", c.name, g.BreakGlass, got, c.want)
		}
	}
}

func mustSigner(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustKey(t *testing.T) Key {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
