package keys

import (
	"errors"
	"strings"
	"testing"
)

func TestTheGrantsFloorRefusesWhatTheServiceServesBelowIt(t *testing.T) {
	floors := func(t *testing.T) *State {
		t.Helper()
		var s State
		a := GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5}
		if !s.AcceptedGrants("web1", a, nil) || s.AcceptedGrants("web1", GrantsFloor{Version: 2, Hash: "sha256:b", Policy: 6}, nil) ||
			!s.AcceptedGrants("web5", a, []string{"sha256:r4", "sha256:r5"}) {
			t.Fatal("AcceptedGrants did not report that version 3 raised the floor and version 2 did not")
		}
		s.Grants["web3"] = a
		s.Grants["web4"] = GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5, RunVersion: 3, RunHash: "sha256:r3"}
		return &s
	}
	doc := func(version uint64, hash string, policy uint64) *GrantsFloor {
		return &GrantsFloor{Version: version, Hash: hash, Policy: policy}
	}
	a, r4, r5, r6 := doc(3, "sha256:a", 5), "sha256:r4", "sha256:r5", "sha256:r6"
	tests := []struct {
		name        string
		server      string
		held        *GrantsFloor
		run         []string
		msg         string
		notRollback bool
		after       *GrantsFloor
	}{
		{"the floor's own document", "web1", a, nil, "", false, nil},
		{"a newer document that another device published", "web1", doc(4, "sha256:c", 6), nil, "", false, nil},
		{"a newer document that ties to the floor's own policy", "web1", doc(4, "sha256:c", 5), nil, "", false, nil},
		{"a server with no floor, whatever the service holds", "web2", nil, nil, "", false, nil},
		{"an older document", "web1", doc(2, "sha256:b", 5), nil, "version 2", false, nil},
		{"another document at the floor's version", "web1", doc(3, "sha256:c", 5), nil, "another document", false, nil},
		{"no document", "web1", nil, nil, "holds none", false, nil},
		{"the floor's own run", "web5", a, []string{r4, r5}, "", false, nil},
		{"a longer run that extends the floor's", "web5", a, []string{r4, r5, r6}, "", false,
			&GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5, RunVersion: 6, RunHash: r6}},
		{"a shorter run than the floor's", "web5", a, []string{r4}, "shorter delegated run", false, nil},
		{"the root alone under a recorded run", "web5", a, nil, "shorter delegated run", false, nil},
		{"a longer run that forks below the recorded top", "web5", a, []string{"sha256:x4", "sha256:x5", "sha256:x6"}, "another delegated run", false, nil},
		{"an owner document at the run's top version", "web5", doc(5, "sha256:b", 5), nil, "", false, doc(5, "sha256:b", 5)},
		{"an owner document below the run's top", "web5", doc(4, "sha256:b", 5), nil, "shorter delegated run", false, nil},
		{"a newer root whose run ends at the recorded top", "web5", doc(4, "sha256:b", 5), []string{"sha256:y5"}, "another delegated run", false, nil},
		{"a floor that the previous binary wrote, under a served run", "web3", a, []string{r4}, "", false,
			&GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5, RunVersion: 4, RunHash: r4}},
		{"a floor whose run is not above its document", "web4", a, []string{r4}, "state.json", true, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := floors(t)
			err := s.CheckGrantsFloor(tc.server, tc.held, tc.run)
			if (tc.msg == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.msg)) || (err != nil && errors.Is(err, ErrGrantsRollback) == tc.notRollback) {
				t.Fatalf("CheckGrantsFloor = %v, want an error with %q that wraps ErrGrantsRollback = %v, or none when the text is empty", err, tc.msg, !tc.notRollback)
			}
			if tc.after == nil {
				return
			}
			if !s.AcceptedGrants(tc.server, *tc.held, tc.run) || s.Grants[tc.server] != *tc.after {
				t.Errorf("AcceptedGrants left the floor %+v, want %+v after it rose", s.Grants[tc.server], *tc.after)
			}
		})
	}
}

func TestAcceptedGrantsNeverLowersTheRecordedTop(t *testing.T) {
	recorded := GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5, RunVersion: 6, RunHash: "sha256:r6"}
	tests := []struct {
		name string
		held GrantsFloor
		run  []string
		rose bool
		want GrantsFloor
	}{
		{"a newer root below the run's top", GrantsFloor{Version: 4, Hash: "sha256:b", Policy: 5}, nil, false, recorded},
		{"a newer root at the run's top", GrantsFloor{Version: 6, Hash: "sha256:c", Policy: 5}, nil, true, GrantsFloor{Version: 6, Hash: "sha256:c", Policy: 5}},
		{"a newer root whose run ends at the recorded top", GrantsFloor{Version: 4, Hash: "sha256:b", Policy: 5}, []string{"sha256:x5", "sha256:x6"}, false, recorded},
		{"the floor's own document under a longer run that skips the recorded top", GrantsFloor{Version: 3, Hash: "sha256:a", Policy: 5},
			[]string{"sha256:x4", "sha256:x5", "sha256:x6", "sha256:x7"}, false, recorded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := State{Grants: map[string]GrantsFloor{"web1": recorded}}
			if rose := s.AcceptedGrants("web1", tc.held, tc.run); rose != tc.rose || s.Grants["web1"] != tc.want {
				t.Errorf("AcceptedGrants = %v, floor %+v, want %v and %+v", rose, s.Grants["web1"], tc.rose, tc.want)
			}
		})
	}
}
