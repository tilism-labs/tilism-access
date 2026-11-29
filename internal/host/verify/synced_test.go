package verify

import (
	"testing"
	"time"
)

func TestSyncedHoldsTheClockToTheWindowOfTheLaterMark(t *testing.T) {
	const (
		hour = 3600
		day  = 24 * hour
		t0   = 1_900_000_000
	)
	at := func(sec int64) time.Time { return time.Unix(t0+sec, 0) }
	for _, row := range []struct {
		name        string
		hours       uint64
		marks       SyncMarks
		clock, mark time.Time
		want        bool
	}{
		{"no hours and no marks", 0, SyncMarks{}, at(0), at(0), true},
		{"neither mark", 24, SyncMarks{}, at(0), at(0), false},
		{"no proof, the clock 1 s before first_sync_apply + 24 h", 24, SyncMarks{FirstSyncApply: t0}, at(day - 1), at(600), true},
		{"no proof, the clock at first_sync_apply + 24 h", 24, SyncMarks{FirstSyncApply: t0}, at(day), at(600), false},
		{"a proof, the clock 1 s before its ts + 24 h", 24, SyncMarks{LastVerifiedSync: t0}, at(day - 1), at(600), true},
		{"a proof, the clock at its ts + 24 h", 24, SyncMarks{LastVerifiedSync: t0}, at(day), at(600), false},
		{"the clock 1 s below the mark, inside the window", 24, SyncMarks{FirstSyncApply: t0}, at(hour - 1), at(hour), false},
		{"no proof, the clock 1 s below first_sync_apply", 24, SyncMarks{FirstSyncApply: t0 + hour}, at(hour - 1), at(0), false},
		{"no proof, the clock at first_sync_apply", 24, SyncMarks{FirstSyncApply: t0 + hour}, at(hour), at(0), true},
		{"a proof 1 h before first_sync_apply, the clock 1 s before first_sync_apply + 24 h",
			24, SyncMarks{LastVerifiedSync: t0, FirstSyncApply: t0 + hour}, at(hour + day - 1), at(hour + 600), true},
		{"first_sync_apply 1 h before a proof, the clock 1 s before the proof + 24 h",
			24, SyncMarks{LastVerifiedSync: t0 + hour, FirstSyncApply: t0}, at(hour + day - 1), at(hour + 600), true},
	} {
		if got := Synced(row.hours, row.marks, row.clock, row.mark); got != row.want {
			t.Errorf("%s: Synced = %v; want %v", row.name, got, row.want)
		}
	}
}
