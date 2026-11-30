package bundle

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// Contract failures, tested with errors.Is. A message quotes attacker text only through [quote], so no refusal grows
// with the input.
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
	// ErrLimit is a document over a cap that keeps the work of reading it finite.
	ErrLimit            = canon.ErrLimit
	ErrUnknownNamespace = errors.New("bundle: unknown namespace")
	// ErrName is a name, a principal, a command or an address that is outside its grammar, or is reserved.
	ErrName = errors.New("bundle: bad name")
	// ErrKey is a key line that is not exactly 1 public key, or a key that is in 2 roles.
	ErrKey = names.ErrKey
	// ErrInvalid is a document that is well formed and breaks a rule of the format, such as a threshold above the
	// number of admin keys, or an account that reaches root under a vendor-run CA.
	ErrInvalid = errors.New("bundle: breaks a rule of the format")
	// ErrUnsupported is a kind of object that the package has no type for, such as a [Kind] that no namespace selects,
	// or a kind given to a constructor that makes another.
	ErrUnsupported = errors.New("bundle: object kind not supported")
	// ErrScope is a revocation record that is well formed and names what its role may not revoke, or that is for
	// another tenant or server, or whose signer is not of the role it names.
	ErrScope = errors.New("bundle: outside the scope of the role")
	// ErrQuorum is a revocation record of a role other than the owner with fewer signatures from its role's keys than its
	// entries need, or a grants document with fewer than admin_threshold. An owner record with too few is kept instead,
	// with [Record.Refused] set.
	ErrQuorum = errors.New("bundle: too few signatures for the record")
	// ErrCap is a revocation record that would take its role past the cap on active entries per server.
	ErrCap = errors.New("bundle: over the cap of its role")
	// ErrStale is a grants document whose version is at or below the applied one. Apply drops it without a refusal.
	ErrStale = errors.New("bundle: version at or below the applied one")
	// ErrChain is a grants document whose previous is not the applied hash. It may follow a document that apply has not
	// reached yet, so apply defers it and tries again after the next document applies.
	ErrChain = errors.New("bundle: previous is not the applied document")
	// ErrStep is a grants document that follows the applied one but moves its version by more than its signer may.
	ErrStep = errors.New("bundle: version step out of range")
	// ErrReplaced is a delegated grants document that an owner document replaced, which apply never applies again.
	ErrReplaced    = errors.New("bundle: replaced by an owner document")
	ErrDuplicateID = errors.New("bundle: duplicate record ID")
	// ErrUnloadable is a stored record that did not load, or whose bytes are not what it was stored as, which the strict
	// walks report, since rendering without it could widen access. A host's render quarantines such a record and goes
	// around it ([RevokeAround]).
	ErrUnloadable = errors.New("bundle: a stored record does not load")
	// ErrRevokedFull is a render whose revoked set would hold more than [MaxRevoked] things, which [RevokeAround] refuses
	// with a [*RevokedFullError]. The host keeps the live generation and waits until a render fits.
	ErrRevokedFull = errors.New("bundle: the revoked set is full")
	// ErrHeldRefused is the verdict on a copy of a record that the host holds and refused, which a candidate that is no
	// better than it gets.
	ErrHeldRefused = errors.New("bundle: the copy held of the record was refused")
	ErrIDMismatch  = errors.New("bundle: record ID is not the hash of its bytes")
)

// RevokedFullError is a render whose revoked set would hold Things things, past Bound ([MaxRevoked]), which wraps
// [ErrRevokedFull]. Quarantined says that a record was quarantined, so the wait can end by the end of the quarantine or
// the expiry of carried things, and otherwise only by retiring or the expiry of what the host holds.
type RevokedFullError struct {
	Things, Bound int
	Quarantined   bool
}

func (e *RevokedFullError) Error() string {
	return fmt.Sprintf("%v: it would hold %d things, past the %d that a render may hold", ErrRevokedFull, e.Things, e.Bound)
}

func (e *RevokedFullError) Unwrap() error { return ErrRevokedFull }

func refuse(sentinel error, format string, args ...any) error {
	return canon.Refuse(sentinel, format, args...)
}

// quote returns b as a Go-quoted string, clipped so that a refusal does not grow with the attacker's text.
func quote(b []byte) string { return canon.Quote(b) }
