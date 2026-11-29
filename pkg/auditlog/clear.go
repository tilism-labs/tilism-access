package auditlog

import (
	"fmt"
	"strconv"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const KindCertIssued = "cert.issued"

const maxKeyID = 128

// clearCheck holds a clear to the members of its kind. The clear is given as its member count and a lookup by name, so
// that rows and wire messages are read by 1 check without copying.
type clearCheck func(n int, get func(name string) (string, bool)) error

// clearKinds maps each kind that has listed clear members to the check of its clear. A kind that is not here has no
// clear that a reader decides anything from.
var clearKinds = map[string]clearCheck{
	KindCertIssued: func(n int, get func(string) (string, bool)) error {
		_, err := parseCertIssued(n, get)
		return err
	},
}

// CheckClear holds clear to the cleartext members of kind, as a writer must, and a kind that lists none must have no
// clear; an empty map is absent. The count is checked before any member is read, so a map of any size costs no more
// than the length check. A refusal wraps [ErrClear] or [ErrLimit].
func CheckClear(kind string, clear map[string]string) error {
	check, listed := clearKinds[kind]
	switch {
	case listed:
		return check(len(clear), func(name string) (string, bool) {
			value, present := clear[name]
			return value, present
		})
	case len(clear) > 0:
		return errUnlistedClear(kind)
	}
	return nil
}

// errUnlistedClear is the refusal of a clear on a kind that lists no clear members, which a reader accepts and decides
// nothing from and a writer must not give.
func errUnlistedClear(kind string) error {
	return fmt.Errorf("%w: a clear on the kind %s, which auditlog.md gives no cleartext members", ErrClear, canon.Quote([]byte(kind)))
}

// CertIssued is the clear of a cert.issued row, member for member. The 3 numbers are Unix seconds for the 2 bounds
// and the certificate's serial, which the clear writes as decimal strings because they can pass 2^53-1.
type CertIssued struct {
	// CA is the fingerprint of the CA key that signed the certificate, as "SHA256:" and the unpadded base64 of 32 bytes.
	CA string
	// Cert is the SHA-256 of the certificate's wire bytes, in 64 lower-case hexadecimal digits.
	Cert string
	// CertFP is the fingerprint of the key that the certificate certifies, spelled as CA is.
	CertFP      string
	KeyID       string
	Serial      uint64
	ValidAfter  uint64
	ValidBefore uint64
}

// certMember is 1 member of a cert.issued clear: its name, the check of its limits, and how it is read from and written
// to a [CertIssued]. set is called only with a value that valid accepted.
type certMember struct {
	name  string
	valid func(string) bool
	get   func(CertIssued) string
	set   func(*CertIssued, string)
}

// certMembers are the members of cert.issued in canonical order, which is the order of a clear's entries. They are the 1
// list, so that the writer and the reader cannot disagree on a name or a limit.
var certMembers = []certMember{
	{"ca", names.ValidFingerprint, func(c CertIssued) string { return c.CA }, func(c *CertIssued, v string) { c.CA = v }},
	{"cert", names.ValidHex32, func(c CertIssued) string { return c.Cert }, func(c *CertIssued, v string) { c.Cert = v }},
	{"cert_fp", names.ValidFingerprint, func(c CertIssued) string { return c.CertFP }, func(c *CertIssued, v string) { c.CertFP = v }},
	{"key_id", validKeyID, func(c CertIssued) string { return c.KeyID }, func(c *CertIssued, v string) { c.KeyID = v }},
	{"serial", names.ValidDecimal, func(c CertIssued) string { return spell(c.Serial) }, func(c *CertIssued, v string) { c.Serial = number(v) }},
	{"valid_after", names.ValidDecimal, func(c CertIssued) string { return spell(c.ValidAfter) }, func(c *CertIssued, v string) { c.ValidAfter = number(v) }},
	{"valid_before", names.ValidDecimal, func(c CertIssued) string { return spell(c.ValidBefore) }, func(c *CertIssued, v string) { c.ValidBefore = number(v) }},
}

func validKeyID(s string) bool { return names.Text(s, 1, maxKeyID) }

func spell(n uint64) string { return strconv.FormatUint(n, 10) }

func number(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

// EncodeCertIssued returns c as the clear of a cert.issued row. It refuses a c that [ParseCertIssued] would refuse of
// that row, with the same sentinel.
func EncodeCertIssued(c CertIssued) (bundle.Entries[string], error) {
	pairs := make([]bundle.Entry[string], len(certMembers))
	for i, m := range certMembers {
		pairs[i] = bundle.Entry[string]{Name: m.name, Value: m.get(c)}
	}
	clear, err := bundle.NewEntries(pairs...)
	if err != nil {
		return bundle.Entries[string]{}, fmt.Errorf("auditlog: %w", err)
	}
	if _, err := parseCertIssued(clear.Len(), clear.Get); err != nil {
		return bundle.Entries[string]{}, err
	}
	return clear, nil
}

// ParseCertIssued reads the clear of r, which must be a cert.issued row, so that a caller cannot read the members of
// one kind off another kind's clear. Another kind, or a clear without exactly the 7 members, is [ErrClear], checked
// before any member is read, and a member outside its limits, or a valid_before not above valid_after, is [ErrLimit].
func ParseCertIssued(r Row) (CertIssued, error) {
	if r.Kind != KindCertIssued {
		return CertIssued{}, fmt.Errorf("%w: a row of the kind %s is not a %s row", ErrClear, canon.Quote([]byte(r.Kind)), KindCertIssued)
	}
	return parseCertIssued(r.Clear.Len(), r.Clear.Get)
}

// parseCertIssued calls get only for the 7 names of [certMembers] and refuses as [ParseCertIssued] does. A count that
// equals theirs and a lookup that finds all 7 leave no member over.
func parseCertIssued(n int, get func(name string) (string, bool)) (CertIssued, error) {
	if n != len(certMembers) {
		return CertIssued{}, fmt.Errorf("%w: clear has %d members, want the %d of %s", ErrClear, n, len(certMembers), KindCertIssued)
	}
	var c CertIssued
	for _, m := range certMembers {
		value, present := get(m.name)
		if !present {
			return CertIssued{}, fmt.Errorf("%w: clear misses the member %s", ErrClear, m.name)
		}
		if !m.valid(value) {
			return CertIssued{}, fmt.Errorf("%w: clear member %s is outside its limits", ErrLimit, m.name)
		}
		m.set(&c, value)
	}
	if c.ValidBefore <= c.ValidAfter {
		return CertIssued{}, fmt.Errorf("%w: clear member valid_before is not above valid_after", ErrLimit)
	}
	return c, nil
}
