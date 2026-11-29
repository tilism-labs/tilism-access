// Package auditlog writes and reads the audit log's formats, so the coordinator and an owner's device share 1
// implementation of each. Every reader holds its input to the encoder's own form, and every refusal wraps 1 of the
// sentinels below and quotes attacker text only through canon.Quote.
package auditlog

import (
	"errors"
	"fmt"
)

const (
	MaxRow         = 131_072
	MaxDetail      = 98_304
	MaxHeadPayload = 256

	Namespace = "tlmaccess-audit-head"

	// GenesisHash is the prev_hash of a tenant's first row. The chain of a tenant starts after a Head with this hash, the
	// tenant, and a seq and ts of 0, which [Chain] takes as its start.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	// ErrNotCanonical is a row whose bytes are not the canonical form of a row: white space, a key out of order or
	// written twice, an unknown or missing field, a value of the wrong type, text that is not UTF-8, or an empty clear.
	ErrNotCanonical = errors.New("auditlog: row is not in canonical form")
	// ErrLimit is a row over [MaxRow], a field outside its limits, or a member of a listed kind's clear outside its
	// limits.
	ErrLimit = errors.New("auditlog: row is outside a limit")
	// ErrClear is a row whose clear holds a member that its kind does not define or misses one, a clear on a kind that has
	// none, or a row of another kind than cert.issued that is read as one.
	ErrClear    = errors.New("auditlog: clear does not hold its kind's members")
	ErrSeq      = errors.New("auditlog: seq does not follow the row before")
	ErrPrevHash = errors.New("auditlog: prev_hash is not the hash of the row before")
	ErrTS       = errors.New("auditlog: ts is below the row before")
	// ErrTenant is a row of another tenant than the chain that it is read into, and a signed head of another tenant than
	// the one that it is verified for.
	ErrTenant        = errors.New("auditlog: row of another tenant")
	ErrHeadNamespace = errors.New("auditlog: head signed in another namespace")
	// ErrHeadKey is a head that names a key outside the audit-head keys it is verified under, or whose signature is not
	// by the key that it names.
	ErrHeadKey     = errors.New("auditlog: head is not signed by a given audit-head key")
	ErrHeadPayload = errors.New("auditlog: head payload is not the canonical form of a head")
)

type field[T any] struct {
	name  string
	valid func(T) bool
}

// checkFields returns the first of fields, in their order, that v breaks, as an error wrapping sentinel, so that a value
// with 2 bad fields always names the same one.
func checkFields[T any](v T, fields []field[T], sentinel error) error {
	for _, f := range fields {
		if !f.valid(v) {
			return fmt.Errorf("%w: %s", sentinel, f.name)
		}
	}
	return nil
}
