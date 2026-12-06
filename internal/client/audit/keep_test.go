package audit

import (
	"testing"
	"time"
)

const nowSeconds = testAt / 1_000_000

func keptUntil(validBefore uint64) KeptRow {
	return KeptRow{CA: testFP, CertFP: testFP, KeyID: "agent-m", Passed: true, ScopeFrom: 1, ScopeTo: 1, ValidAfter: validBefore - 3600, ValidBefore: validBefore}
}

func judgedThrough(validBefore, less uint64) uint64 {
	return validBefore*1_000_000 + micros(time.Hour) - less
}

func manyRows(n int) []KeptRow {
	rows := make([]KeptRow, n)
	for i := range rows {
		rows[i] = keptUntil(nowSeconds + 10_000 + uint64(i))
	}
	return rows
}

func TestDropKeptHoldsARowForEveryHostAndDropsItByAgeOrCount(t *testing.T) {
	recent := nowSeconds - 3600
	covered := &Applied{Proof: true, TS: testAt}
	tests := []struct {
		name   string
		hosts  []Host
		listed []string
		rows   []KeptRow
		kept   int
		marks  []uint64
		group  Kind
	}{
		{
			name:  "a row stays while 1 of 2 hosts has not judged through",
			hosts: []Host{{Name: "a", JudgedThrough: judgedThrough(recent, 0)}, {Name: "b"}}, listed: []string{"a", "b"},
			rows: []KeptRow{keptUntil(recent)}, kept: 1, marks: []uint64{0, 0},
		},
		{
			name:  "a row stays when a host is 1 microsecond short of judged through",
			hosts: []Host{{Name: "a", JudgedThrough: judgedThrough(recent, 1)}}, listed: []string{"a"},
			rows: []KeptRow{keptUntil(recent)}, kept: 1, marks: []uint64{0},
		},
		{
			name:  "a row goes once every host has judged through the hour after its valid_before, and no mark is raised",
			hosts: []Host{{Name: "a", JudgedThrough: judgedThrough(recent, 0)}, {Name: "b", JudgedThrough: judgedThrough(recent, 0)}}, listed: []string{"a", "b"},
			rows: []KeptRow{keptUntil(recent)}, kept: 0, marks: []uint64{0, 0},
		},
		{
			name:  "a host that the policy lists and that has no entry yet holds the row",
			hosts: []Host{{Name: "a", JudgedThrough: judgedThrough(recent, 0)}}, listed: []string{"a", "b"},
			rows: []KeptRow{keptUntil(recent)}, kept: 1, marks: []uint64{0},
		},
		{
			name:  "a row goes 30 days past its valid_before and raises the mark of the host that held it",
			hosts: []Host{{Name: "a"}}, listed: []string{"a"},
			rows: []KeptRow{keptUntil(nowSeconds - 30*86_400)}, kept: 0, marks: []uint64{nowSeconds - 30*86_400},
		},
		{
			name:  "a row 1 second short of 30 days stays",
			hosts: []Host{{Name: "a"}}, listed: []string{"a"},
			rows: []KeptRow{keptUntil(nowSeconds - 30*86_400 + 1)}, kept: 1, marks: []uint64{0},
		},
		{
			name:  "262,145 rows drop the oldest valid_before, which raises the covered host's mark and is an alarm",
			hosts: []Host{{Name: "a", Applied: covered}}, listed: []string{"a"},
			rows: manyRows(MaxKeptRows + 1), kept: MaxKeptRows, marks: []uint64{nowSeconds + 10_000}, group: KindDropAlarm,
		},
		{
			name:  "the same drop with a host that has no applied report is a notice",
			hosts: []Host{{Name: "a"}}, listed: []string{"a"},
			rows: manyRows(MaxKeptRows + 1), kept: MaxKeptRows, marks: []uint64{nowSeconds + 10_000}, group: KindDropNotice,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New()
			s.Hosts, s.Kept = tt.hosts, tt.rows
			if err := s.dropKept(tt.listed, testAt); err != nil {
				t.Fatal(err)
			}
			if len(s.Kept) != tt.kept {
				t.Errorf("%d rows stay, want %d", len(s.Kept), tt.kept)
			}
			if tt.kept == MaxKeptRows && s.Kept[0].ValidBefore != nowSeconds+10_001 {
				t.Errorf("the oldest row that stays is valid until %d, want the second row's %d", s.Kept[0].ValidBefore, nowSeconds+10_001)
			}
			for i, h := range s.Hosts {
				if h.DropMark != tt.marks[i] {
					t.Errorf("host %s has the drop mark %d, want %d", h.Name, h.DropMark, tt.marks[i])
				}
			}
			var kinds []Kind
			for _, g := range s.Open.Groups {
				kinds = append(kinds, g.Kind)
			}
			if (tt.group == "") != (len(kinds) == 0) || len(kinds) > 1 || len(kinds) == 1 && kinds[0] != tt.group {
				t.Errorf("open entries of the kinds %v, want %q", kinds, tt.group)
			}
		})
	}
}
