//go:build unix

package report

import (
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Last is the applied report that a sealed outbox file carries. The signature is not checked, because only apply writes
// the outbox; the payload is held to the format.
func Last(s wire.Sealed) (hostreport.AppliedReport, error) {
	r, err := hostreport.DecodeApplied(s.Payload)
	if err != nil {
		return hostreport.AppliedReport{}, fmt.Errorf("report: the last applied report: %w", err)
	}
	return r, nil
}

// RolledBack is whether an applied report of the document hash at version must say rolled_back, against last, the host's
// previous report. It is true when version is below last's, and stays true while the host runs the document that last named
// with rolled_back, so that 1 report missed by sync does not hide it.
func RolledBack(last hostreport.AppliedReport, ok bool, hash string, version uint64) bool {
	return ok && (version < last.Version || (last.RolledBack && hash == last.Hash))
}

// Reissue seals last again with a fresh nonce, the next ts and sync's key as it is now, and replaces outbox/applied.json
// with it. Every other fact, time_mark included, stays that of the run that built last, but the login facts, server
// accounts and routine CA's facts are the one-shot's own, from logins, accounts and ca. The caller holds
// [spool.Spool.LockReports].
func (p Publisher) Reissue(last hostreport.AppliedReport, logins LoginRun, accounts *ServerAccounts, ca CA, fetcherKey []byte, now time.Time) error {
	return p.writeApplied(now, func(nonce string, ts uint64) ([]byte, error) {
		r := last
		r.FetcherKey, r.Nonce, r.TS = fetcherLine(fetcherKey), nonce, ts
		r = withCA(withServerAccounts(withLogins(r, logins), accounts), ca)
		return encodeApplied(&r)
	})
}
