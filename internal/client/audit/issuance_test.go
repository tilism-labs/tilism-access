package audit

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/auditlog"
)

func TestTheIssuanceCheckJudgesARowByItsKeyItsLifetimeAndTheClock(t *testing.T) {
	const old, current, other = "SHA256:old", "SHA256:current", "SHA256:other"
	versions := []version{
		{number: 3, agents: map[string]string{"agent-m": old}, keys: map[string]bool{old: true}},
		{number: 4, agents: map[string]string{"agent-m": current}, keys: map[string]bool{current: true}},
		{number: 5, agents: map[string]string{"agent-m": current, "other": other}, keys: map[string]bool{current: true, other: true}},
	}
	now := testAt
	tests := []struct {
		name   string
		from   uint64
		row    issued
		drops  []DropBound
		reason string
	}{
		{name: "the agent's own key in the newest version", from: 4, row: row(current, 3600, now), reason: ""},
		{name: "another agent's key", from: 4, row: row(other, 3600, now), reason: reasonKey},
		{name: "a key that version 3 dropped, on a row read with floor version 4", from: 4, row: row(old, 3600, now), reason: reasonKey},
		{name: "the same key on a row read with floor version 3", from: 3, row: row(old, 3600, now), reason: ""},
		{name: "a lifetime of 86,460 s", from: 4, row: row(current, 86_460, now), reason: ""},
		{name: "a lifetime of 86,461 s", from: 4, row: row(current, 86_461, now), reason: reasonLifetime},
		{name: "a row 9 minutes ahead of the clock", from: 4, row: row(current, 3600, now+micros(9*time.Minute)), reason: ""},
		{name: "a row 11 minutes ahead of the clock", from: 4, row: row(current, 3600, now+micros(11*time.Minute)), reason: reasonAhead},
		{name: "a key seen dropped that has no bound yet", from: 4, row: row(current, 3600, now), drops: []DropBound{{Fingerprint: current}}, reason: ""},
		{name: "a key seen dropped, on the row at its bound", from: 4, row: at(row(current, 3600, now), 10), drops: []DropBound{{Fingerprint: current, Bounded: true, Seq: 10}}, reason: ""},
		{name: "a key seen dropped, on the row above its bound", from: 4, row: at(row(current, 3600, now), 11), drops: []DropBound{{Fingerprint: current, Bounded: true, Seq: 10}}, reason: reasonKey},
		{name: "a key seen dropped whose bound a restart set to 0", from: 4, row: at(row(current, 3600, now), 1), drops: []DropBound{{Fingerprint: current, Bounded: true}}, reason: reasonKey},
		{name: "a row that fails on its key and its lifetime gives the key", from: 4, row: row(other+"x", 86_461, now), reason: reasonKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check, err := newIssuanceCheck(versions, tt.from, tt.drops, now)
			if err != nil {
				t.Fatal(err)
			}
			if got := check.reason(tt.row); got != tt.reason {
				t.Errorf("reason %q, want %q", got, tt.reason)
			}
		})
	}
}

func row(key string, lifetime, ts uint64) issued {
	return issued{seq: 20, ts: ts, cert: auditlog.CertIssued{KeyID: "agent-m", CertFP: key, ValidAfter: 1000, ValidBefore: 1000 + lifetime}}
}

func at(r issued, seq uint64) issued {
	r.seq = seq
	return r
}
