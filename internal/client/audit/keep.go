package audit

import (
	"math"
	"slices"
	"time"
)

const (
	// keepAfter is how long past a row's valid_before every host must be judged through before the device lets the row go.
	keepAfter     = time.Hour
	coveredWithin = 24 * time.Hour
)

// satMicros is s in microseconds, saturating: a time that would overflow is the latest time, so a row with it is never old
// enough to drop and is never judged through.
func satMicros(s uint64) uint64 {
	if s > math.MaxUint64/1_000_000 {
		return math.MaxUint64
	}
	return s * 1_000_000
}

func satAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func (h Host) holds(row KeptRow) bool {
	return h.JudgedThrough < satAdd(satMicros(row.ValidBefore), micros(keepAfter))
}

func (h Host) covered(now uint64) bool {
	return h.Applied != nil && h.Applied.Proof && h.Applied.TS <= now && now-h.Applied.TS < micros(coveredWithin)
}

func (s State) holders(row KeptRow) []int {
	var out []int
	for i, h := range s.Hosts {
		if h.holds(row) {
			out = append(out, i)
		}
	}
	return out
}

func (s *State) raise(holders []int, row KeptRow, now uint64) (coveredHost bool) {
	for _, i := range holders {
		h := &s.Hosts[i]
		if row.ValidBefore > h.DropMark {
			h.DropMark = row.ValidBefore
			coveredHost = coveredHost || h.covered(now)
		}
	}
	return coveredHost
}

// unentered counts the hosts that the policy head lists and no host entry holds yet. Such a host holds every row and has no mark
// to raise.
func (s State) unentered(listed []string) int {
	n := 0
	for _, name := range listed {
		if !slices.ContainsFunc(s.Hosts, func(h Host) bool { return h.Name == name }) {
			n++
		}
	}
	return n
}

// dropKept drops a row that no listed host holds any more, a row at its valid_before plus 30 days whatever the coverage, and
// the rows past the cap oldest valid_before first; the last 2 raise the drop mark of every host that still held the row. A drop
// by count is an alarm when it raised the mark of a covered host, and a notice otherwise.
func (s *State) dropKept(listed []string, now uint64) error {
	waiting := s.unentered(listed)
	kept := s.Kept[:0]
	for _, row := range s.Kept {
		holders := s.holders(row)
		switch {
		case len(holders) == 0 && waiting == 0:
		case satAdd(satMicros(row.ValidBefore), micros(retention)) <= now:
			s.raise(holders, row, now)
		default:
			kept = append(kept, row)
		}
	}
	s.Kept = kept
	return s.dropByCount(now)
}

// dropByCount drops the rows past [MaxKeptRows], those with the oldest valid_before first and the earlier row of 2 alike.
func (s *State) dropByCount(now uint64) error {
	over := len(s.Kept) - MaxKeptRows
	if over <= 0 {
		return nil
	}
	order := make([]int, len(s.Kept))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		switch {
		case s.Kept[a].ValidBefore < s.Kept[b].ValidBefore:
			return -1
		case s.Kept[a].ValidBefore > s.Kept[b].ValidBefore:
			return 1
		}
		return 0
	})
	gone := make([]bool, len(s.Kept))
	for _, i := range order[:over] {
		gone[i] = true
	}
	kept := s.Kept[:0]
	for i, row := range s.Kept {
		if !gone[i] {
			kept = append(kept, row)
			continue
		}
		kind := KindDropNotice
		if s.raise(s.holders(row), row, now) {
			kind = KindDropAlarm
		}
		if err := s.Open.Add("", kind, Entry{At: now}); err != nil {
			return err
		}
	}
	s.Kept = kept
	return nil
}
