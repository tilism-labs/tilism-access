package verify

import "time"

// SyncMarks are the 2 marks that decide whether a host counts as synced, in Unix seconds, and 0 for a mark that the host
// does not have. FirstSyncApply is the host's clock when it first applied a grants document that sets
// `routine_sync_hours`.
type SyncMarks struct {
	LastVerifiedSync, FirstSyncApply uint64
}

const secondsPerHour = 3600

// Synced reports whether a host counts as synced: with no `routine_sync_hours` it is, and otherwise only while clock is before
// hours after the later of the 2 marks. The window is read against clock and not mark, and a host with neither mark or a clock
// below its mark or its first_sync_apply is not synced, so that a clock set back holds off nothing.
func Synced(hours uint64, m SyncMarks, clock, mark time.Time) bool {
	if hours == 0 {
		return true
	}
	start := max(m.LastVerifiedSync, m.FirstSyncApply)
	if start == 0 || clock.Before(mark) {
		return false
	}
	if m.FirstSyncApply != 0 && clock.Before(time.Unix(int64(m.FirstSyncApply), 0)) { //nolint:gosec // at most 2^53-1 (canon's integers)
		return false
	}
	// hours is at most 8,784 and a mark at most 2^53-1 (canon's integers), so the sum fits an int64.
	end := time.Unix(int64(start+hours*secondsPerHour), 0) //nolint:gosec // bounded as above
	return clock.Before(end)
}
