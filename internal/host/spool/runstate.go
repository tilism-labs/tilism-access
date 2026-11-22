package spool

import (
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const StatusName = "status.json"

// RunStale is how old a "running" mark may be before a reader takes the run as dead: a run killed at its unit's start
// timeout, or by the OOM killer, never clears the mark. It is the unit's start timeout (cmd.RunTimeout), above which no
// run is alive.
const RunStale = 40 * time.Minute

// Status is the whole of status.json, which apply writes with [canon.Encode] and [ApplyRunning] reads strictly, so a
// field that apply adds is added here. Started is the run's start in Unix seconds, and is kept when the run ends.
type Status struct {
	Running bool  `bundle:"running"`
	Started int64 `bundle:"started"`
}

var statusLimits = canon.Limits{MaxBytes: 1 << 10, MaxDepth: 1, MaxKey: 16, MaxString: 64, MaxEntries: 8, MaxValues: 8, MaxHeld: 4 << 10}

// ApplyRunning says whether status.json marks an apply run in progress, which sync waits out before it writes into the
// inbox because the path unit ignores inbox changes meanwhile. A missing, undecodable, stale or future-dated status is
// "not running", since a wrong answer costs only the timer's 60 seconds.
func ApplyRunning(base string, now time.Time) bool {
	st, err := ReadStatus(base)
	if err != nil || !st.Running {
		return false
	}
	age := now.Sub(time.Unix(st.Started, 0))
	return age >= 0 && age < RunStale
}

// ReadStatus reads status.json, which anyone may read, so it is all that a caller who is not root learns of apply. A
// file that is missing or does not decode is an error.
func ReadStatus(base string) (Status, error) {
	b, err := readBaseFile(base, StatusName, statusLimits.MaxBytes)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if _, err := canon.Decode(b, statusLimits, &st); err != nil {
		return Status{}, fmt.Errorf("spool: %s: %w", StatusName, err)
	}
	return st, nil
}
