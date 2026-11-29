package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// maxRecordEntries is the most entries a record holds, adds and retires together.
const maxRecordEntries = 1000

// Revocation is a revocation record: one role's statement that some access is revoked, and for the owner that some records
// are dropped. Its ID is the SHA-256 of its canonical bytes, [RecordID], so it carries no sequence number and no chain.
type Revocation struct {
	Tenant string       `bundle:"tenant"`
	Role   string       `bundle:"role"`
	Scope  string       `bundle:"scope"`
	TS     uint64       `bundle:"ts"`
	Add    List[Target] `bundle:"add,omitempty,max=1000"`
	// Retire names records, by ID, that the host drops, entries and all. Only an owner record has it. A retire needs the
	// signatures its target needed, and the retire record itself is never dropped.
	Retire List[string] `bundle:"retire,omitempty,max=1000"`
}

// Target is one entry of a record's add list, in exactly 1 shape: Key alone, CA and Serial or CA and ID, which alone may
// carry NotAfter, CA and Principal, or CA, Principal and Command. CA and Key are key lines, and Serial is written as a
// decimal string.
type Target struct {
	CA        string `bundle:"ca,omitempty"`
	Command   string `bundle:"command,omitempty"`
	ID        string `bundle:"id,omitempty"`
	Key       string `bundle:"key,omitempty"`
	NotAfter  int64  `bundle:"not_after,omitempty"`
	Principal string `bundle:"principal,omitempty"`
	Serial    uint64 `bundle:"serial,omitempty,decimal"`
}

// RecordID is the ID of a record: "sha256:" and the 64 lower-case hex digits of the SHA-256 of its canonical bytes, the
// spelling that a grants document's `previous` has.
func RecordID(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func roleOf(kind Kind) string {
	switch kind {
	case KindRevokeOwner:
		return "owner"
	case KindRevokeNarrowing:
		return "narrowing"
	case KindRevokeAgent:
		return "agent"
	case KindRevokeDelegated:
		return delegatedPrefix
	case KindGrants, KindGrantsDelegated, KindSync:
	}
	return ""
}

const delegatedPrefix = "delegated:"

// DelegatedRole is the role of the records that the delegation with the ID signs, "delegated:<id>". It checks nothing of
// the ID, which [Parse] holds to its grammar in a record.
func DelegatedRole(id string) string { return delegatedPrefix + id }

const scopeTenant, scopeServerPrefix = names.ScopeTenant, names.ScopeServerPrefix

func isRevocation(kind Kind) bool { return roleOf(kind) != "" }

// decodeRevocation decodes raw as a revocation record of the given kind and holds it to the rules of the format. It
// returns the bytes the decoder charged, which the cost table compares with what was measured.
func decodeRevocation(kind Kind, raw []byte) (*Revocation, int, error) {
	r := new(Revocation)
	charged, err := canon.Decode(raw, limitsFor(kind), r)
	if err == nil {
		err = validateRevocation(kind, r)
	}
	if err != nil {
		return nil, charged, err
	}
	return r, charged, nil
}

// validateRevocation holds a decoded record to every rule of the format that reads the record alone. What a role may
// revoke, and what the record needs signed, depend on the grants document the host runs and are [Admit]'s.
func validateRevocation(kind Kind, r *Revocation) error {
	if !names.ValidTenant(r.Tenant) {
		return refuse(ErrName, "tenant %s", quote([]byte(r.Tenant)))
	}
	if err := checkRole(kind, r.Role); err != nil {
		return err
	}
	if !names.ValidScope(r.Scope) {
		return refuse(ErrName, "scope %s is neither tenant nor server:<name>", quote([]byte(r.Scope)))
	}
	switch n := r.Add.Len() + r.Retire.Len(); {
	case n == 0:
		return refuse(ErrInvalid, "a record with no entries")
	case n > maxRecordEntries:
		return refuse(ErrLimit, "%d entries, over the %d a record may hold", n, maxRecordEntries)
	}
	if r.Retire.Len() > 0 && kind != KindRevokeOwner {
		return refuse(ErrInvalid, "a %v record has retire, which only the owner's has", kind)
	}
	for i, t := range r.Add.All() {
		if err := validateTarget(t); err != nil {
			return fmt.Errorf("add[%d]: %w", i, err)
		}
	}
	for i, id := range r.Retire.All() {
		if !names.ValidPreviousHash(id) {
			return refuse(ErrInvalid, "retire[%d] %s is not sha256: and 64 hex digits", i, quote([]byte(id)))
		}
	}
	return nil
}

// checkRole holds role to its grammar and to the namespace the record was signed in. The namespace is the verifier's
// word for who signed, so a record that names another role is refused before any rule reads what it revokes.
func checkRole(kind Kind, role string) error {
	want := roleOf(kind)
	if kind == KindRevokeDelegated {
		id, ok := strings.CutPrefix(role, delegatedPrefix)
		if !ok || !validDelegationID(id) {
			return refuse(ErrName, "role %s is not delegated:<id>", quote([]byte(role)))
		}
		return nil
	}
	if role != want {
		return refuse(ErrInvalid, "role %s in the namespace of %v, which is %q", quote([]byte(role)), kind, want)
	}
	return nil
}

type targetKind uint8

const (
	tKey targetKind = iota + 1
	tSerial
	tID
	tPrincipal
	tLine
)

func (t Target) shape() (targetKind, error) {
	named := 0
	for _, present := range []bool{t.Serial != 0, t.ID != "", t.Principal != ""} {
		if present {
			named++
		}
	}
	switch {
	case t.Key != "":
		if t.CA != "" || named > 0 || t.Command != "" || t.NotAfter != 0 {
			return 0, refuse(ErrInvalid, "an entry with a key holds nothing else")
		}
		return tKey, nil
	case t.CA == "":
		return 0, refuse(ErrInvalid, "an entry names neither a key nor a CA")
	case named != 1:
		return 0, refuse(ErrInvalid, "an entry under a CA names exactly 1 of a serial, an ID and a principal, not %d", named)
	case t.Command != "" && t.Principal == "":
		return 0, refuse(ErrInvalid, "a command needs the principal it is forced for")
	case t.NotAfter != 0 && t.Principal != "":
		return 0, refuse(ErrInvalid, "not_after is for a serial or an ID, and a principal entry has none")
	case t.Serial != 0:
		return tSerial, nil
	case t.ID != "":
		return tID, nil
	case t.Command != "":
		return tLine, nil
	}
	return tPrincipal, nil
}

func validateTarget(t Target) error {
	kind, err := t.shape()
	if err != nil {
		return err
	}
	if t.NotAfter < 0 {
		return refuse(ErrInvalid, "not_after %d is before 1970", t.NotAfter)
	}
	if t.Key != "" {
		if _, err := names.KeyLine(t.Key); err != nil {
			return err
		}
	}
	if t.CA != "" {
		if _, err := names.KeyLine(t.CA); err != nil {
			return err
		}
	}
	if t.ID != "" && !names.ValidCertID(t.ID) {
		return refuse(ErrName, "certificate ID %s", quote([]byte(t.ID)))
	}
	if t.Principal != "" {
		if err := principal("principal", t.Principal); err != nil {
			return err
		}
	}
	if kind == tLine && !names.ValidLineCommand(t.Command) {
		return refuse(ErrName, "command %s", quote([]byte(t.Command)))
	}
	return nil
}

// NewRevocationDraft returns the canonical bytes of r, which a signer signs in the namespace of kind, and the draft
// that [ParseDraft] reads from them. It holds r to the rules of [Parse], so a record that it returns is one that Parse
// accepts once it is signed.
func NewRevocationDraft(kind Kind, r Revocation) (Draft, []byte, error) {
	if !isRevocation(kind) {
		return Draft{}, nil, refuse(ErrUnsupported, "%v is not a revocation", kind)
	}
	return newDraft(kind, &r)
}
