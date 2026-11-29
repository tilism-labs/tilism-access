package bundle

import (
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// The namespaces of the signed objects. A namespace names the signer's role, so a verifier fixes which keys may have
// signed an object before anything reads it, and Parse takes the type of the object from it.
const (
	NamespaceGrants          = "tlmaccess-grants"
	NamespaceGrantsDelegated = "tlmaccess-grants-delegated"
	NamespaceRevokeOwner     = "tlmaccess-revoke-owner"
	NamespaceRevokeNarrowing = "tlmaccess-revoke-narrowing"
	NamespaceRevokeAgent     = "tlmaccess-revoke-agent"
	NamespaceRevokeDelegated = "tlmaccess-revoke-delegated"
	NamespaceSync            = "tlmaccess-sync"
)

// RecordNamespaces are the namespaces of the 4 roles that sign a revocation record, in the order that a reader tries them.
// A reader tries each, since the record's own `role` field is unread until a signature covers it.
func RecordNamespaces() []string {
	return []string{NamespaceRevokeOwner, NamespaceRevokeNarrowing, NamespaceRevokeAgent, NamespaceRevokeDelegated}
}

// Kind is the type of a signed object, 1 for each namespace, since the role of the signer decides which rules apply to
// the object.
type Kind uint8

const (
	KindGrants Kind = iota + 1
	KindGrantsDelegated
	KindRevokeOwner
	KindRevokeNarrowing
	KindRevokeAgent
	KindRevokeDelegated
	KindSync
)

func (k Kind) String() string {
	switch k {
	case KindGrants:
		return "grants"
	case KindGrantsDelegated:
		return "delegated grants"
	case KindRevokeOwner:
		return "owner revocation"
	case KindRevokeNarrowing:
		return "narrowing revocation"
	case KindRevokeAgent:
		return "agent revocation"
	case KindRevokeDelegated:
		return "delegate revocation"
	case KindSync:
		return "sync"
	}
	return "unknown"
}

func kindOf(namespace string) (Kind, bool) {
	switch namespace {
	case NamespaceGrants:
		return KindGrants, true
	case NamespaceGrantsDelegated:
		return KindGrantsDelegated, true
	case NamespaceRevokeOwner:
		return KindRevokeOwner, true
	case NamespaceRevokeNarrowing:
		return KindRevokeNarrowing, true
	case NamespaceRevokeAgent:
		return KindRevokeAgent, true
	case NamespaceRevokeDelegated:
		return KindRevokeDelegated, true
	case NamespaceSync:
		return KindSync, true
	}
	return 0, false
}

type object struct {
	kind       Kind
	grants     *Grants
	revocation *Revocation
	syncProof  *SyncProof
}

func decodeObject(kind Kind, raw []byte) (object, error) {
	switch kind {
	case KindGrants, KindGrantsDelegated:
		g, _, err := decodeGrants(kind, raw)
		if err != nil {
			return object{}, err
		}
		return object{kind: kind, grants: g}, nil
	case KindRevokeOwner, KindRevokeNarrowing, KindRevokeAgent, KindRevokeDelegated:
		r, _, err := decodeRevocation(kind, raw)
		if err != nil {
			return object{}, err
		}
		return object{kind: kind, revocation: r}, nil
	case KindSync:
		s, _, err := decodeSyncProof(raw)
		if err != nil {
			return object{}, err
		}
		return object{kind: kind, syncProof: s}, nil
	}
	return object{}, refuse(ErrUnsupported, "%v", kind)
}

// decodeGrants decodes raw as a grants document of the given kind and holds it to the rules of the format. It returns
// the bytes the decoder charged, which the cost table compares with what was measured.
func decodeGrants(kind Kind, raw []byte) (*Grants, int, error) {
	g := new(Grants)
	lim := limitsFor(kind)
	charged, err := canon.Decode(raw, lim, g)
	if err == nil {
		err = validateGrants(g)
	}
	if err == nil {
		err = checkDelegatedNoWindow(kind, g)
	}
	if err != nil {
		return nil, charged, err
	}
	return g, charged, nil
}

// Parsed is an object that a verifier accepted, decoded, with its signer. Only [Parse] makes a non-zero Parsed, and the
// rules of apply take it and not a [Draft], so an object that nobody signed cannot reach them.
type Parsed struct {
	signer sshsig.Verified
	object
}

// Parse decodes the message that v carries, taking the type of the object from the namespace that v was verified in, so
// nothing the message says picks its own type. An unknown namespace is [ErrUnknownNamespace], and Parse panics on the
// zero Verified.
func Parse(v sshsig.Verified) (Parsed, error) {
	kind, ok := kindOf(v.Namespace())
	if !ok {
		return Parsed{}, refuse(ErrUnknownNamespace, "%s", quote([]byte(v.Namespace())))
	}
	obj, err := decodeObject(kind, v.Message())
	if err != nil {
		return Parsed{}, err
	}
	return Parsed{signer: v, object: obj}, nil
}

// Namespace is the namespace the object was verified in. It panics on the zero Parsed.
func (p Parsed) Namespace() string { return p.signer.Namespace() }

// Keys are the distinct keys that signed the object. It panics on the zero Parsed.
func (p Parsed) Keys() []ssh.PublicKey { return p.signer.Keys() }

// Kind is the type of the object. It panics on the zero Parsed.
func (p Parsed) Kind() Kind {
	_ = p.signer.Namespace()
	return p.kind
}

// Grants is the grants document, and false for another kind. The copy is read-only (see [Parsed]). It panics on the
// zero Parsed.
func (p Parsed) Grants() (Grants, bool) {
	_ = p.signer.Namespace()
	if p.grants == nil {
		return Grants{}, false
	}
	return *p.grants, true
}

// Revocation is the revocation record, and false for another kind. The copy is read-only (see [Parsed]). It panics on
// the zero Parsed.
func (p Parsed) Revocation() (Revocation, bool) {
	_ = p.signer.Namespace()
	if p.revocation == nil {
		return Revocation{}, false
	}
	return *p.revocation, true
}

// Draft is an object that nobody has signed, read for the CLI to show, edit or sign. It is a different type from
// [Parsed], and no function that acts on a signed object takes it.
type Draft struct {
	object
}

// ParseDraft decodes raw as an unsigned object of the given kind, with the same decoder, caps and refusals as
// [Parse]. The kind is the caller's, since no namespace exists yet.
func ParseDraft(kind Kind, raw []byte) (Draft, error) {
	obj, err := decodeObject(kind, raw)
	if err != nil {
		return Draft{}, err
	}
	return Draft{object: obj}, nil
}

// newDraft encodes v and returns the draft that [ParseDraft] reads from the bytes, so that no draft is built that Parse
// would refuse once it is signed.
func newDraft(kind Kind, v any) (Draft, []byte, error) {
	raw, err := canon.Encode(v)
	if err != nil {
		return Draft{}, nil, err
	}
	d, err := ParseDraft(kind, raw)
	if err != nil {
		return Draft{}, nil, err
	}
	return d, raw, nil
}

// DraftKind is the type of the object. The accessors of a Draft are named apart from those of a [Parsed], so that no
// interface that asks for Parsed's methods is satisfied by a draft.
func (d Draft) DraftKind() Kind { return d.kind }

// DraftRevocation is the revocation record, and false for another kind. The copy is read-only (see [Parsed]).
func (d Draft) DraftRevocation() (Revocation, bool) {
	if d.revocation == nil {
		return Revocation{}, false
	}
	return *d.revocation, true
}

// DraftGrants is the grants document, and false for another kind. The copy is read-only (see [Parsed]).
func (d Draft) DraftGrants() (Grants, bool) {
	if d.grants == nil {
		return Grants{}, false
	}
	return *d.grants, true
}
