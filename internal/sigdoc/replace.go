package sigdoc

import (
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// TSRules is how 1 kind of owner-signed document answers whether a new document may replace the one held, by its `ts`.
// The kinds share the comparison and each brings its own window and sentinels, so that a caller tests its own error
// with errors.Is.
type TSRules struct {
	Window          time.Duration
	Ahead, NotNewer error
}

// Check returns nil when a document signed at ts may replace the one the caller holds. It refuses with r.Ahead when ts
// is past now by more than r.Window and with r.NotNewer when ts is not greater than the floor. floor stays the ts of a
// held document that no longer verifies, because an older document by a current admin key could otherwise put the
// retired one back.
func (r TSRules) Check(ts uint64, floor, heldTS *uint64, now time.Time) error {
	if limit := now.Add(r.Window).Unix(); ts > uint64(max(limit, 0)) {
		return canon.Refuse(r.Ahead, "ts %d is more than %s past the clock", ts, r.Window)
	}
	if heldTS != nil && (floor == nil || *floor < *heldTS) {
		floor = heldTS
	}
	if floor != nil && ts <= *floor {
		return canon.Refuse(r.NotNewer, "ts %d is not greater than the floor %d", ts, *floor)
	}
	return nil
}
