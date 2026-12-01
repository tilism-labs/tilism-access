package keys

import (
	"errors"
	"slices"
	"testing"
)

func TestCheckRestoreItemHoldsIDAndNameToTheirForms(t *testing.T) {
	tests := []struct {
		name     string
		id, item string
		ok       bool
	}{
		{"a server", RestoreServers, "db1.example.com", true},
		{"a device", RestoreDevices, "ipad", true},
		{"an agent", RestoreAgents, "ci-runner", true},
		{"a delegation's ID, which is not an agent's name", RestoreAgents, "owner", true},
		{"the CA, which names nothing", RestoreCA, "", true},
		{"an id that is no item's", "phones", "ipad", false},
		{"a name for the CA", RestoreCA, "x", false},
		{"no name for a device", RestoreDevices, "", false},
		{"a device label in upper case", RestoreDevices, "IPad", false},
		{"a server that is no host name", RestoreServers, "db 1", false},
		{"an agent name that is neither an agent's nor a delegation's", RestoreAgents, "Ci Runner", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckRestoreItem(tc.id, tc.item)
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRestoreItem)) {
				t.Errorf("CheckRestoreItem(%q, %q) = %v, want ok %v and an error that wraps ErrRestoreItem", tc.id, tc.item, err, tc.ok)
			}
		})
	}
}

func TestDismissKeepsTheNewestVersionOfAnItemAndReportsWhetherItChanged(t *testing.T) {
	var s State
	steps := []struct {
		version uint64
		changed bool
		want    uint64
	}{{4, true, 4}, {4, false, 4}, {3, false, 4}, {7, true, 7}}
	for _, step := range steps {
		if changed := s.Dismiss(RestoreDevices, "ipad", step.version); changed != step.changed || len(s.Dismissed) != 1 || s.Dismissed[0].Version != step.want {
			t.Errorf("Dismiss at version %d = %v, with %+v, want changed %v and the 1 item at version %d", step.version, changed, s.Dismissed, step.changed, step.want)
		}
	}
	if !s.Dismiss(RestoreDevices, "pad", 2) || len(s.Dismissed) != 2 {
		t.Errorf("another item's dismissal = %+v, want it recorded beside the first", s.Dismissed)
	}
}

func TestDropUnowedDismissalsKeepsOnlyWhatTheWalkStillOwes(t *testing.T) {
	w := RemovalWalk{Version: 9, Items: []WalkedItem{{ID: RestoreDevices, Name: "ipad", Version: 4}}}
	held, gone, ahead := Dismissal{ID: RestoreDevices, Name: "ipad", Version: 5}, Dismissal{ID: RestoreServers, Name: "db1", Version: 7}, Dismissal{ID: RestoreCA, Version: 10}
	s := State{Dismissed: []Dismissal{held, gone, ahead}}
	if !s.DropUnowedDismissals(w) || !slices.Equal(s.Dismissed, []Dismissal{held, ahead}) {
		t.Errorf("the dismissals left are %+v, want %+v without the one of the item that the walk does not hold", s.Dismissed, []Dismissal{held, ahead})
	}
}
