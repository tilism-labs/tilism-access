package policydoc

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// Contract failures, tested with errors.Is. A refusal about a field is a [FieldError], read with errors.As for the field's path,
// and a message quotes attacker text only through [quote], so no refusal grows with the input.
var (
	// ErrNotCanonical is a document whose bytes are not the RFC 8785 canonical form of what they say, or not JSON at
	// all.
	ErrNotCanonical = canon.ErrNotCanonical
	ErrDuplicateKey = canon.ErrDuplicateKey
	// ErrUnknownField is a key that no field of the object's type has, including a known name in another case.
	ErrUnknownField = canon.ErrUnknownField
	ErrMissingField = canon.ErrMissingField
	// ErrFieldType is a value of the wrong JSON type for its field, null included, which no field uses for "absent".
	ErrFieldType = canon.ErrFieldType
	ErrLimit     = canon.ErrLimit
	// ErrKey is a key line that is not exactly 1 public key, or a key that is in 2 roles.
	ErrKey = names.ErrKey

	ErrNamespace = errors.New("policydoc: not a policy document namespace")
	// ErrName is a name, a label, a command, an address or a target that is outside its grammar, or that 2 hosts share.
	ErrName = errors.New("policydoc: bad name")
	// ErrInvalid is a document that is well formed and breaks a rule of the format, such as a grant for an agent that
	// the document does not declare.
	ErrInvalid = errors.New("policydoc: breaks a rule of the format")
	// ErrChain is a document that does not follow the head it is checked against: another tenant, a version that is not the head's plus 1, a previous that is not the hash of the head, or a first
	// document that claims a head. A key list that names another tenant or a policy that is not the head's is one too.
	ErrChain = errors.New("policydoc: does not follow the head")
	// ErrQuorum is a document whose signers fail a count of [Shortfall], or an anchor whose threshold no quorum can
	// meet.
	ErrQuorum  = errors.New("policydoc: too few signatures for the change")
	ErrExpired = errors.New("policydoc: expired")
	// ErrNotNewer is a key list whose version is not above that of the list held for the same key, or a key handle
	// document whose ts is not above the floor of its tenant and label.
	ErrNotNewer = errors.New("policydoc: document is not newer than the one held")
	// ErrRootGroup is a role in a group that reaches root on the host family it is compiled for. Only [CheckRootGroups]
	// returns it, because [Parse] never reads the list of such groups.
	ErrRootGroup = errors.New("policydoc: role in a group that reaches root")
	// ErrScope is a certificate that a delegation's scope, or the grants that the routine CA signs under, do not allow,
	// or a key handle document for another tenant than the head's, or for a key that is no admin key of the head under
	// its label.
	ErrScope = errors.New("policydoc: outside the scope of the delegation")
	// ErrCannotClose is a head or an anchor that no set of its signers can close ([ClosureShortfall]). It is never an
	// [ErrQuorum], so a caller tells a closure that more keys can still sign from one that no key can.
	ErrCannotClose = errors.New("policydoc: the account can't be closed under this head or anchor")
)

// FieldError is a refusal about 1 field, with the field's path, and is the decoder's error too. A struct field appends "."
// and its JSON key, a list element "[i]", and a value of an object with arbitrary keys `["key"]`, so `grants[2].on` is the
// target of the third grant.
type FieldError = canon.FieldError

func refuse(sentinel error, format string, args ...any) error {
	return canon.Refuse(sentinel, format, args...)
}

// refuseAt is [refuse] for a refusal about the field at path, as a [FieldError]. The detail does not say which field it
// is, since the message starts with the path.
func refuseAt(path string, sentinel error, format string, args ...any) error {
	return canon.At(path, canon.Refuse(sentinel, format, args...))
}

// quote returns s as a Go-quoted string, clipped so that a refusal does not grow with the attacker's text.
func quote(s string) string { return canon.Quote([]byte(s)) }
