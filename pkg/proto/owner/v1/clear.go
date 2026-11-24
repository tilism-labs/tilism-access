package ownerv1

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	// maxKeyID is the longest key ID of a certificate member.
	maxKeyID = 128

	// clearOverhead is what a non-empty clear adds to [EventLen] for `"clear":{},` and the white space that protojson
	// adds around it.
	clearOverhead = 16
	// memberOverhead is what each member adds to [EventLen] for the 4 quotes, the colon and the comma, and the white
	// space that protojson adds after the colon and the comma.
	memberOverhead = 8
)

// member is 1 member of a clear and the check that holds its value to its limits. The check refuses a value of another
// length before it reads it.
type member struct {
	name  string
	valid func(value string) bool
}

// clearKind is the cleartext members of 1 kind. They are checked in the order given, so a clear with 2 bad members
// always names the same one, and a crossCheck runs only after every member passed its own check.
type clearKind struct {
	members    []member
	crossCheck func(clear map[string]string) error
}

// clearKinds maps each kind that has a clear to its entry. A kind that is not here has no clear.
var clearKinds = map[ActivityKind]clearKind{
	ActivityKind_ACTIVITY_KIND_CERT_ISSUED: {
		members: []member{
			{"ca", names.ValidFingerprint},
			{"cert", names.ValidHex32},
			{"cert_fp", names.ValidFingerprint},
			{"key_id", func(v string) bool { return names.Text(v, 1, maxKeyID) }},
			{"serial", names.ValidDecimal},
			{"valid_after", names.ValidDecimal},
			{"valid_before", names.ValidDecimal},
		},
		crossCheck: checkCertWindow,
	},
}

// CheckClear holds the clear of an event of the given kind to the cleartext members listed for that kind, and a kind
// with none listed has no clear. The count is checked before any member is read, so a map of any size costs no more
// than the length check.
func CheckClear(kind ActivityKind, clear map[string]string) error {
	entry, listed := clearKinds[kind]
	switch {
	case !listed && len(clear) == 0:
		return nil
	case !listed:
		return fmt.Errorf("clear on kind %s, which auditlog.md gives no cleartext members", kind)
	case len(clear) != len(entry.members):
		return fmt.Errorf("clear has %d members, want the %d of %s", len(clear), len(entry.members), kind)
	}
	for _, m := range entry.members {
		value, present := clear[m.name]
		if !present {
			return fmt.Errorf("clear misses the member %s", m.name)
		}
		if !m.valid(value) {
			return fmt.Errorf("clear member %s is outside its limits", m.name)
		}
	}
	if entry.crossCheck != nil {
		return entry.crossCheck(clear)
	}
	return nil
}

// checkCertWindow refuses a cert.issued clear whose valid_before is not above its valid_after. Both are decimal strings
// that passed [names.ValidDecimal].
func checkCertWindow(clear map[string]string) error {
	a, errA := strconv.ParseUint(clear["valid_after"], 10, 64)
	b, errB := strconv.ParseUint(clear["valid_before"], 10, 64)
	if err := errors.Join(errA, errB); err != nil || b <= a {
		return errors.New("clear member valid_before is not above valid_after")
	}
	return nil
}
