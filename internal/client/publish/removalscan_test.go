package publish

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestARemovalStoreKeepsWhatARemovalTookButAServerThatAVersionUnlists(t *testing.T) {
	full := fullShape()
	removal := full.edited(func(s *checklistShape) {
		s.admins = without(s.admins, "ipad")
		delete(s.reads, "r-ipad")
		s.agents, s.delegations = nil, nil
	})
	backupBack := removal.edited(func(s *checklistShape) { s.agents = []string{"backup"} })
	macGone := removal.edited(func(s *checklistShape) { s.admins = without(s.admins, "mac") })
	macLost := removal.edited(func(s *checklistShape) { s.admins = without(s.admins, "mac"); delete(s.reads, "r-mac") })
	db1Gone := removal.edited(func(s *checklistShape) { s.hosts = without(s.hosts, "db1") })
	var manyRemovals []checklistShape
	for range 100 {
		manyRemovals = append(manyRemovals, macGone, removal)
	}
	all := []string{"servers db1@2", "servers web1@2", "devices ipad@2", "agents backup@2", "agents deploy@2"}
	tests := []struct {
		name  string
		later []checklistShape
		want  []string
	}{
		{"an agent that a later version holds again shows again when an ordinary publish drops it again", []checklistShape{backupBack, removal}, all},
		{"what nothing holds again outlives 100 later removals", manyRemovals, all},
		{"a server that version 3 drops and version 4 adds again is in no item of the removal at version 2", []checklistShape{db1Gone, removal},
			[]string{"servers web1@2", "devices ipad@2", "agents backup@2", "agents deploy@2"}},
		{"a removal at version 5 after the server came back takes it again at 5", []checklistShape{db1Gone, removal, macLost},
			[]string{"servers db1@5", "servers web1@5", "devices ipad@2", "devices mac@5", "agents backup@2", "agents deploy@2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			docs := checklistDocs{t, map[string]string{}}
			store := &removalStore{took: takenItems{}}
			var head policydoc.Doc
			for i, shape := range append([]checklistShape{full, removal}, tc.later...) {
				head = docs.doc(uint64(i+1), shape)
				store.note(head)
			}
			var got []string
			for _, item := range restoreOf(store.took, head, nil) {
				got = append(got, fmt.Sprintf("%s@%d", strings.TrimSpace(item.ID+" "+nameOf(item)), store.took[itemKey{item.ID, nameOf(item)}]))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("the checklist is %q, want %q", got, tc.want)
			}
		})
	}
}
