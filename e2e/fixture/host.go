package fixture

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	Tenant = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	// Account is the owner's account on the host. The host makes it from a role of the first document that names it and
	// grants no sudo, because the host makes only role accounts and the root account.
	Account = "owner"

	// coordinatorURL is under .invalid, which never resolves, and the pin matches no certificate, so no test reaches a
	// coordinator.
	coordinatorURL = "https://coordinator.invalid"
	coordinatorPin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	lifespan       = 24 * time.Hour
)

func Principal(account, server string) string { return account + "@" + server }

// Coordinator is the coordination service that an anchor sends a host to: a tenant that the service holds, its URL, and the
// pin of its TLS certificate. Recovery are the tenant's recovery keys, which the first document has to name.
type Coordinator struct {
	Tenant, URL, Pin string
	Recovery         []ssh.PublicKey
}

// Anchor is the enrolment anchor that `tilism host add` sends to `tlmaccess-apply enroll`: server, the integration-sshd tenant, the 1
// admin key that signs the first document, and a coordinator that cannot be reached.
func Anchor(server string, admin ssh.PublicKey) ([]byte, error) {
	return AnchorAt(Coordinator{Tenant: Tenant, URL: coordinatorURL, Pin: coordinatorPin}, server, admin)
}

// AnchorAt is [Anchor] for a host that enrols into the coordinator c. [hostanchor.Encode] refuses what the host would,
// such as a tenant that is not a lower-case UUID.
func AnchorAt(c Coordinator, server string, admin ssh.PublicKey) ([]byte, error) {
	coord, err := svc.New(c.URL, c.Pin, "", "")
	if err != nil {
		return nil, fmt.Errorf("fixture: coordinator: %w", err)
	}
	return hostanchor.Encode(hostanchor.Anchor{Tenant: c.Tenant, Server: server, AdminKeys: []ssh.PublicKey{admin}, Threshold: 1,
		RecoveryKeys: c.Recovery, Coordinator: coord})
}

// Document is a signed grants document or revocation record: the signed bytes, their detached signature, and the hash
// that the host reports a grants document by.
type Document struct {
	Kind     wire.Kind
	Raw, Sig []byte
	Hash     string
}

type Edit func(*bundle.Grants) error

// Grants is the owner's first grants document for server, signed by admin, changed by edits and held to the rules of
// [bundle.Parse]. Two documents built with the same now end at the same time, so that a narrowing does not read as a
// widening.
func Grants(server string, admin ssh.Signer, now time.Time, edits ...Edit) (Document, error) {
	return sign(server, admin, now, edits, func(g bundle.Grants) ([]byte, error) {
		_, raw, err := bundle.NewGrantsDraft(g)
		return raw, err
	})
}

// Unvalidated is [Grants] without the rules of Parse, for a document that the host must refuse.
func Unvalidated(server string, admin ssh.Signer, now time.Time, edits ...Edit) (Document, error) {
	return sign(server, admin, now, edits, func(g bundle.Grants) ([]byte, error) { return canon.Encode(&g) })
}

func sign(server string, admin ssh.Signer, now time.Time, edits []Edit, encode func(bundle.Grants) ([]byte, error)) (Document, error) {
	g := bundle.Grants{Tenant: Tenant, Server: server, Version: 1, Expires: now.Add(lifespan).Unix(),
		AdminKeys: bundle.NewList(keyLine(admin.PublicKey())), AdminThreshold: 1}
	owner := upsert(func(d *bundle.Grants) *bundle.Entries[bundle.AccessRole] { return &d.Roles }, Account, func(r *bundle.AccessRole) { r.Account = Account })
	for _, e := range append([]Edit{AdminPrincipals(Account, Principal(Account, server)), owner}, edits...) {
		if err := e(&g); err != nil {
			return Document{}, fmt.Errorf("fixture: grants document: %w", err)
		}
	}
	raw, err := encode(g)
	if err != nil {
		return Document{}, fmt.Errorf("fixture: grants document: %w", err)
	}
	sig, err := sshsig.Sign(admin, bundle.NamespaceGrants, raw)
	if err != nil {
		return Document{}, fmt.Errorf("fixture: sign the grants document: %w", err)
	}
	return Document{Kind: wire.KindGrants, Raw: raw, Sig: sig, Hash: bundle.RecordID(raw)}, nil
}

func keyLine(pub ssh.PublicKey) string { return strings.TrimSpace(string(Line(pub))) }

func upsert[V any](field func(*bundle.Grants) *bundle.Entries[V], name string, change func(*V)) Edit {
	return func(g *bundle.Grants) error {
		entries := field(g)
		v, _ := entries.Get(name)
		change(&v)
		pairs := []bundle.Entry[V]{{Name: name, Value: v}}
		for e := range entries.All() {
			if e.Name != name {
				pairs = append(pairs, e)
			}
		}
		var err error
		*entries, err = bundle.NewEntries(pairs...)
		return err
	}
}

func editAccount(name string, change func(*bundle.Account)) Edit {
	return upsert(func(g *bundle.Grants) *bundle.Entries[bundle.Account] { return &g.Accounts }, name, change)
}

func AdminPrincipals(account string, principals ...string) Edit {
	return editAccount(account, func(a *bundle.Account) { a.AdminPrincipals = bundle.NewList(principals...) })
}

func RoutinePrincipals(account string, principals ...string) Edit {
	return editAccount(account, func(a *bundle.Account) { a.RoutinePrincipals = bundle.NewList(principals...) })
}

func BoundedLines(account string, lines ...bundle.Line) Edit {
	return editAccount(account, func(a *bundle.Account) { a.Bounded = bundle.NewList(lines...) })
}

func Delegated(account, id string, principals ...string) Edit {
	return func(g *bundle.Grants) error {
		list, err := bundle.NewEntries(bundle.Entry[bundle.List[string]]{Name: id, Value: bundle.NewList(principals...)})
		if err != nil {
			return err
		}
		return editAccount(account, func(a *bundle.Account) { a.Delegated = list })(g)
	}
}

func PolicyDelegation(server string, key ssh.PublicKey, end time.Time, accounts ...string) bundle.Delegation {
	return bundle.Delegation{Keys: bundle.NewList(keyLine(key)), Quorum: 1, Expires: end.Unix(),
		Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("policy"), Accounts: bundle.NewList(accounts...)}}
}

func AddDelegation(id string, d bundle.Delegation) Edit {
	return upsert(func(g *bundle.Grants) *bundle.Entries[bundle.Delegation] { return &g.Delegations }, id, func(old *bundle.Delegation) { *old = d })
}

// RoutineCA gives the document the routine CA pub, held by the vendor, which is what an absent operator means.
func RoutineCA(pub ssh.PublicKey) Edit {
	return func(g *bundle.Grants) error {
		g.RoutineCA = keyLine(pub)
		return nil
	}
}

func RootAccount(name string) Edit {
	return func(g *bundle.Grants) error {
		g.RootAccount = name
		return nil
	}
}

// BreakGlass gives the document the emergency keys, which log in as root when account is empty, and otherwise as account,
// which a document with a root account needs and no role may name.
func BreakGlass(account string, keys ...ssh.PublicKey) Edit {
	return func(g *bundle.Grants) error {
		lines := make([]string, len(keys))
		for i, k := range keys {
			lines[i] = keyLine(k)
		}
		g.BreakGlass = bundle.NewList(lines...)
		if account != "" {
			g.BreakGlassAccount = account
		}
		return nil
	}
}

func Follows(prev Document, version uint64) Edit {
	return func(g *bundle.Grants) error {
		g.Version, g.Previous = version, prev.Hash
		return nil
	}
}

// Revocation is the owner's revocation record for server that revokes targets, signed by admin alone, which is the
// quorum of the first document.
func Revocation(server string, admin ssh.Signer, now time.Time, targets ...bundle.Target) (Document, error) {
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: Tenant, Role: "owner",
		Scope: names.ScopeServerPrefix + server, TS: uint64(now.Unix()), Add: bundle.NewList(targets...)}) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		return Document{}, fmt.Errorf("fixture: revocation record: %w", err)
	}
	sig, err := sshsig.Sign(admin, bundle.NamespaceRevokeOwner, raw)
	if err != nil {
		return Document{}, fmt.Errorf("fixture: sign the revocation record: %w", err)
	}
	return Document{Kind: wire.KindRevocation, Raw: raw, Sig: sig, Hash: bundle.RecordID(raw)}, nil
}

func RevokeSerial(ca ssh.PublicKey, serial uint64) bundle.Target {
	return bundle.Target{CA: keyLine(ca), Serial: serial}
}

func RevokeID(ca ssh.PublicKey, id string) bundle.Target {
	return bundle.Target{CA: keyLine(ca), ID: id}
}

func RevokeKey(pub ssh.PublicKey) bundle.Target { return bundle.Target{Key: keyLine(pub)} }

// InboxEntry is the file that tlmaccess-syncd would write into the inbox for d, stamped with build, the build ID of the
// apply that reads it.
func InboxEntry(build string, d Document) ([]byte, error) {
	return wire.Encode(wire.Envelope{Build: build, Kind: d.Kind, Object: d.Raw, Sigs: [][]byte{d.Sig}})
}
