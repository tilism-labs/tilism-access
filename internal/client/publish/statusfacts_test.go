package publish

import (
	"slices"
	"testing"
)

func TestTheStateOfALineIsTheFirstOfTheFixedOrderThatHolds(t *testing.T) {
	t.Parallel()
	words := []State{
		"unreadable", "not-enrolled", "no-report", "unverifiable", "clock-ahead", "stale", "waiting", "unconfirmed", "behind", "ahead",
		"other-document", "needs-look", "current",
	}
	if !slices.Equal(stateOrder, words) {
		t.Fatalf("the states are %q in this order, want %q", stateOrder, words)
	}
	for i, early := range words {
		for _, late := range words[i+1:] {
			for _, found := range [][2]State{{early, late}, {late, early}} {
				var l ServerLine
				l.look(found[0], "first found")
				l.look(found[1], "found second")
				if l.State != early {
					t.Errorf("a line that holds %q and then %q has the state %q, want %q, the earlier of the 2", found[0], found[1], l.State, early)
				}
			}
		}
	}
}
