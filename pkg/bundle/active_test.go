package bundle

import (
	"slices"
	"testing"
)

func activeAt(rec Stored, i uint64, tg Target) ActiveEntry {
	return ActiveEntry{Record: rec.ID, Index: i, Target: tg}
}

func TestActiveEntriesKeptFollowsTheHostsVerdictAndNotTheRoleRulesOfTheDocument(t *testing.T) {
	signed := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 9}), 6)
	refused := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 10}), 6)
	refused.Refused = true
	rotated := revGrants()
	rotated.NarrowingKey = testKey(13)
	var got []ActiveEntry
	for e, err := range ActiveEntriesKept(rotated, seq(signed, refused), hostNow) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	want := []ActiveEntry{activeAt(signed, 0, Target{CA: testKey(5), Serial: 9})}
	if !slices.Equal(got, want) {
		t.Errorf("ActiveEntriesKept = %+v; want %+v", got, want)
	}
}
