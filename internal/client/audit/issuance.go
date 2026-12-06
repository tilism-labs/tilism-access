package audit

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/auditlog"
)

// The reasons that a row fails the issuance check. The first that holds is the row's reason.
const (
	reasonKey      = "key"
	reasonLifetime = "lifetime"
	reasonAhead    = "ahead"
)

const maxLifetime = uint64(routineLifetime / time.Second)

// ErrArchive is a policy archive that does not end at the version that the run's policy chain reached.
var ErrArchive = errors.New("audit: the policy archive does not reach the version that the run followed to")

type issued struct {
	seq, ts uint64
	cert    auditlog.CertIssued
}

func readIssued(rows []auditlog.Row) ([]issued, error) {
	out := make([]issued, 0, len(rows))
	for _, row := range rows {
		cert, err := auditlog.ParseCertIssued(row)
		if err != nil {
			return nil, fmt.Errorf("audit: the row at seq %d: %w", row.Seq, err)
		}
		out = append(out, issued{seq: row.Seq, ts: row.TS, cert: cert})
	}
	return out, nil
}

type issuanceCheck struct {
	scope  []version
	bounds map[string]uint64
	now    uint64
}

// newIssuanceCheck builds the check for a scope that starts at the version from. A key that has no bound yet is not in bounds,
// and passes.
func newIssuanceCheck(versions []version, from uint64, drops []DropBound, now uint64) (issuanceCheck, error) {
	scope := scopeOf(versions, from)
	if len(scope) == 0 {
		return issuanceCheck{}, fmt.Errorf("%w: it holds nothing from version %d", ErrArchive, from)
	}
	bounds := make(map[string]uint64, len(drops))
	for _, d := range drops {
		if d.Bounded {
			bounds[d.Fingerprint] = d.Seq
		}
	}
	return issuanceCheck{scope: scope, bounds: bounds, now: now}, nil
}

func (c issuanceCheck) reason(row issued) string {
	switch {
	case !c.keyHolds(row):
		return reasonKey
	case row.cert.ValidBefore-row.cert.ValidAfter > maxLifetime:
		return reasonLifetime
	case row.ts > c.now+micros(clockSkew):
		return reasonAhead
	}
	return ""
}

// keyHolds is step 1: the row's cert_fp is the key that a version of the scope gives the agent that key_id names, and the key
// is not 1 that the device has seen dropped, for a row above the drop's bound.
func (c issuanceCheck) keyHolds(row issued) bool {
	if bound, dropped := c.bounds[row.cert.CertFP]; dropped && row.seq > bound {
		return false
	}
	return slices.ContainsFunc(c.scope, func(v version) bool { return v.agents[row.cert.KeyID] == row.cert.CertFP })
}

// keep keeps each row with its scope and its verdict, and lists a row that failed as an alarm, or as an unverifiable row when
// the run is the device's first check, because the row's scope may predate the device.
func (s *State) keep(rows []issued, c issuanceCheck, firstCheck bool) error {
	kind := KindRowAlarm
	if firstCheck {
		kind = KindRowUnverifiable
	}
	from, to := c.scope[0].number, c.scope[len(c.scope)-1].number
	for _, row := range rows {
		reason := c.reason(row)
		s.Kept = append(s.Kept, KeptRow{
			CA: row.cert.CA, CertFP: row.cert.CertFP, FirstCheck: firstCheck, KeyID: row.cert.KeyID, Passed: reason == "",
			ScopeFrom: from, ScopeTo: to, Serial: row.cert.Serial, ValidAfter: row.cert.ValidAfter, ValidBefore: row.cert.ValidBefore,
		})
		if reason == "" {
			continue
		}
		if err := s.Open.Add("", kind, Entry{At: row.ts, KeyID: row.cert.KeyID, Reason: reason, Serial: row.cert.Serial}); err != nil {
			return err
		}
	}
	return nil
}
