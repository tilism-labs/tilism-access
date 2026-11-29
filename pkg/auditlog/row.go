package auditlog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	maxActor = 256
	maxKind  = 64
)

// Row is 1 row of a tenant's activity log. Seq and TS are held to 2^53-1 by the canonical form, and TS is in UTC
// microseconds.
type Row struct {
	Actor string `bundle:"actor"`
	// Clear is the cleartext members of the row's kind, and empty when the row has none. It is checked only for a kind
	// that this package lists.
	Clear bundle.Entries[string] `bundle:"clear,omitempty"`
	// Detail is the sealed detail as standard base64 with padding, which only the coordinator can open.
	Detail   string `bundle:"detail"`
	ID       string `bundle:"id"`
	Kind     string `bundle:"kind"`
	PrevHash string `bundle:"prev_hash"`
	Seq      uint64 `bundle:"seq"`
	Tenant   string `bundle:"tenant"`
	TS       uint64 `bundle:"ts"`
}

// rowLimits sets every cap but depth to the row's size, because a kind that this package does not list may hold any
// members in its clear.
var rowLimits = canon.Limits{MaxBytes: MaxRow, MaxDepth: 2, MaxKey: MaxRow, MaxString: MaxRow, MaxEntries: MaxRow, MaxValues: MaxRow, MaxHeld: 4 << 20}

var rowFields = []field[Row]{
	{"actor", func(r Row) bool { return len(r.Actor) >= 1 && len(r.Actor) <= maxActor }},
	{"detail", func(r Row) bool { return validDetail(r.Detail) }},
	{"id", func(r Row) bool { return names.ValidTenant(r.ID) }},
	{"kind", func(r Row) bool { return validKind(r.Kind) }},
	{"prev_hash", func(r Row) bool { return names.ValidHex32(r.PrevHash) }},
	{"seq", func(r Row) bool { return r.Seq >= 1 }},
	{"tenant", func(r Row) bool { return names.ValidTenant(r.Tenant) }},
}

// validate is the check of both [EncodeRow] and [ParseRow], so that the coordinator never writes a row that a reader
// refuses.
func (r Row) validate() error {
	if err := checkFields(r, rowFields, ErrLimit); err != nil {
		return err
	}
	if check, listed := clearKinds[r.Kind]; listed {
		return check(r.Clear.Len(), r.Clear.Get)
	}
	return nil
}

// validDetail reports whether s is standard base64 with padding in its 1 spelling, of at most [MaxDetail] bytes. The
// decoded bytes are encoded again and compared, because the decoder skips line breaks.
func validDetail(s string) bool {
	if len(s) > MaxDetail {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && base64.StdEncoding.EncodeToString(b) == s
}

func validKind(s string) bool {
	if len(s) < 1 || len(s) > maxKind {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}

// HashRow returns the SHA-256 of raw in 64 lower-case hexadecimal digits, which the next row names as its prev_hash. It
// checks nothing, so hash only bytes that [ParseRow] accepted.
func HashRow(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// EncodeRow returns r as its canonical bytes. It refuses a row that [ParseRow] would refuse, with the same sentinel, a
// clear on a kind that is not listed with [ErrClear], and text that is not UTF-8 with [ErrNotCanonical].
func EncodeRow(r Row) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	if _, listed := clearKinds[r.Kind]; !listed && r.Clear.Len() > 0 {
		return nil, errUnlistedClear(r.Kind)
	}
	raw, err := canon.Encode(&r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotCanonical, err)
	}
	return raw, nil
}

// ParseRow checks that raw is the canonical form of a row within the limits of the table, with the clear of a listed
// kind holding exactly its members, and returns the row and its [HashRow]. A refusal wraps [ErrNotCanonical], [ErrLimit]
// or [ErrClear] and returns the zero Row.
func ParseRow(raw []byte) (Row, string, error) {
	r, err := canon.DecodeChecked(raw, rowLimits, Row.validate)
	if err != nil {
		return Row{}, "", rowRefusal(err)
	}
	return r, HashRow(raw), nil
}

// rowRefusal is the sentinel of a refusal of the canonical decoder or of [Row.validate]. The decoder's refusals are
// [ErrNotCanonical], including a member written twice in clear, except for its size limits, which are [ErrLimit].
func rowRefusal(err error) error {
	switch {
	case errors.Is(err, ErrLimit), errors.Is(err, ErrClear):
		return err
	case errors.Is(err, canon.ErrLimit):
		return fmt.Errorf("%w: %w", ErrLimit, err)
	}
	return fmt.Errorf("%w: %w", ErrNotCanonical, err)
}

// Head is the head of r, whose bytes hash to hash: the row's own hash, seq, tenant and ts, which a coordinator signs
// for the row.
func (r Row) Head(hash string) Head {
	return Head{Hash: hash, Seq: r.Seq, Tenant: r.Tenant, TS: r.TS}
}
