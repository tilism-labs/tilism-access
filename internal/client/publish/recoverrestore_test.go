package publish

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type checklistShape struct {
	admins      []string // the labels of the admin keys; a label that starts with "recovery" is a recovery key
	reads       map[string]string
	hosts       []string
	agents      []string
	delegations []string
	ca          bool
	glass       int
}

func fullShape() checklistShape {
	return checklistShape{
		admins: []string{"ipad", "mac", "recovery-1"}, reads: map[string]string{"r-ipad": "ipad", "r-mac": "mac", "r-rec": "recovery-1"},
		hosts: []string{"db1", "web1"}, agents: []string{"backup"}, delegations: []string{"deploy"}, ca: true, glass: 2,
	}
}

func (s checklistShape) edited(edit func(*checklistShape)) checklistShape {
	s.admins, s.hosts, s.agents, s.delegations = slices.Clone(s.admins), slices.Clone(s.hosts), slices.Clone(s.agents), slices.Clone(s.delegations)
	s.reads = maps.Clone(s.reads)
	edit(&s)
	return s
}

func without(list []string, name string) []string {
	return slices.DeleteFunc(list, func(n string) bool { return n == name })
}

type checklistDocs struct {
	t     *testing.T
	lines map[string]string
}

func (d checklistDocs) line(name string) string {
	if d.lines[name] == "" {
		d.lines[name] = keyLineOf(d.t)
	}
	return d.lines[name]
}

func (d checklistDocs) doc(version uint64, s checklistShape) policydoc.Doc {
	d.t.Helper()
	doc := policydoc.Doc{Version: version}
	var admins []policydoc.AdminKey
	for _, label := range s.admins {
		kind := "software"
		if strings.HasPrefix(label, "recovery") {
			kind = policydoc.KindRecovery
		}
		admins = append(admins, policydoc.AdminKey{Key: d.line("admin-" + label), Label: label, Kind: kind})
	}
	doc.AdminKeys = policydoc.NewList(admins...)
	var reads []policydoc.ReadKey
	for _, name := range slices.Sorted(maps.Keys(s.reads)) {
		reads = append(reads, policydoc.ReadKey{Key: d.line(name), Device: s.reads[name]})
	}
	doc.ReadKeys = policydoc.NewList(reads...)
	var glass []string
	for i := range s.glass {
		glass = append(glass, d.line("glass-"+string(rune('a'+i))))
	}
	doc.BreakGlass = policydoc.NewList(glass...)
	if s.ca {
		doc.RoutineCA = d.line("ca")
	}
	doc.Hosts = entriesOf(d.t, s.hosts, func(string) policydoc.Host { return policydoc.Host{} })
	doc.Agents = entriesOf(d.t, s.agents, func(name string) policydoc.Agent { return policydoc.Agent{Key: d.line("agent-" + name)} })
	doc.Delegations = entriesOf(d.t, s.delegations, func(string) policydoc.Delegation { return policydoc.Delegation{} })
	return doc
}

func entriesOf[V any](t *testing.T, names []string, value func(string) V) policydoc.Entries[V] {
	t.Helper()
	var pairs []policydoc.Entry[V]
	for _, name := range names {
		pairs = append(pairs, policydoc.Entry[V]{Name: name, Value: value(name)})
	}
	entries, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestRestoreOfListsWhatRemovalsTookThatTheHeadDoesNotHoldAgain(t *testing.T) {
	type edit = func(*checklistShape)
	dropIPad := func(s *checklistShape) { s.admins = without(s.admins, "ipad"); delete(s.reads, "r-ipad") }
	dropIPadAnd := func(more edit) edit { return func(s *checklistShape) { dropIPad(s); more(s) } }
	dropAgents := func(s *checklistShape) { s.agents, s.delegations = nil, nil }
	noGlass := func(s *checklistShape) { s.glass = 0 }
	noCA := func(s *checklistShape) { s.ca = false }
	nothing := func(*checklistShape) {}
	behind := map[string]State{"db1": StateBehind, "web1": StateUnconfirmed, "app1": StateBehind}
	current := map[string]State{"db1": StateCurrent, "web1": StateNeedsLook, "app1": StateCurrent}
	tests := []struct {
		name      string
		removals  []edit
		head      edit
		states    map[string]State
		dismissed []keys.Dismissal
		want      []string
	}{
		{"a device that went with its read key names it and each server of the policy", []edit{dropIPad}, nothing, behind,
			nil, []string{"servers db1", "servers web1", "devices ipad"}},
		{"a server that is current or needs a look is no item", []edit{dropIPad}, nothing, current, nil, []string{"devices ipad"}},
		{"a server that the head no longer lists is no item", []edit{dropIPad}, func(s *checklistShape) { s.hosts = without(s.hosts, "web1") }, behind,
			nil, []string{"servers db1", "devices ipad"}},
		{"a server that the account added after the removal is no item", []edit{dropIPad}, func(s *checklistShape) { s.hosts = append(s.hosts, "app1") }, behind,
			nil, []string{"servers db1", "servers web1", "devices ipad"}},
		{"the head holds the device's label again", []edit{dropIPad}, func(s *checklistShape) { s.admins = append(s.admins, "ipad") }, current, nil, nil},
		{"a move's old key, whose read key went to the new key, names no device and no server", []edit{func(s *checklistShape) {
			s.admins, s.reads["r-ipad"] = append(without(s.admins, "ipad"), "ipad2"), "ipad2"
		}}, nothing, behind, nil, nil},
		{"a recovery key that went with a read key names its servers and no device", []edit{func(s *checklistShape) { s.admins = without(s.admins, "recovery-1"); delete(s.reads, "r-rec") }}, nothing, behind,
			nil, []string{"servers db1", "servers web1"}},
		{"an agent and a delegation that went are named, with the device", []edit{dropIPadAnd(dropAgents)}, nothing, current,
			nil, []string{"devices ipad", "agents backup", "agents deploy"}},
		{"the head holds the agent again", []edit{dropIPadAnd(dropAgents)}, func(s *checklistShape) { s.agents = []string{"backup"} }, current,
			nil, []string{"devices ipad", "agents deploy"}},
		{"a removal that keeps the agent and the delegation takes none, whatever the head holds later", []edit{dropIPad}, dropAgents, current, nil, []string{"devices ipad"}},
		{"the head holds the delegation again", []edit{dropIPadAnd(dropAgents)}, func(s *checklistShape) { s.delegations = []string{"deploy"} }, current,
			nil, []string{"devices ipad", "agents backup"}},
		{"the routine CA that went is named until the head names one", []edit{dropIPadAnd(noCA)}, nothing, current, nil, []string{"devices ipad", "ca"}},
		{"a removal that keeps the routine CA takes none, whatever the head holds later", []edit{dropIPad}, noCA, current, nil, []string{"devices ipad"}},
		{"the head names a routine CA again", []edit{dropIPadAnd(noCA)}, func(s *checklistShape) { s.ca = true }, current, nil, []string{"devices ipad"}},
		{"the last break-glass key that went is named until the head holds one", []edit{dropIPadAnd(noGlass)}, nothing, current,
			nil, []string{"devices ipad", "break-glass"}},
		{"the head holds a break-glass key again", []edit{dropIPadAnd(noGlass)}, func(s *checklistShape) { s.glass = 1 }, current, nil, []string{"devices ipad"}},
		{"a removal that leaves a break-glass key takes none, whatever the head holds later", []edit{dropIPadAnd(func(s *checklistShape) { s.glass = 1 })}, noGlass, current,
			nil, []string{"devices ipad"}},
		{"an item that 2 removals took is named once", []edit{dropIPad, dropIPad}, nothing, current, nil, []string{"devices ipad"}},
		{"a dismissal at the removal's version hides the item", []edit{dropIPad}, nothing, current,
			[]keys.Dismissal{{ID: keys.RestoreDevices, Name: "ipad", Version: 4}}, nil},
		{"a later removal that takes the item again shows it past an older dismissal", []edit{dropIPad, dropIPad}, nothing, current,
			[]keys.Dismissal{{ID: keys.RestoreDevices, Name: "ipad", Version: 4}}, []string{"devices ipad"}},
		{"a dismissal of another item hides nothing", []edit{dropIPad}, nothing, current,
			[]keys.Dismissal{{ID: keys.RestoreDevices, Name: "pad", Version: 9}, {ID: keys.RestoreAgents, Name: "ipad", Version: 9}}, []string{"devices ipad"}},
		{"no removal lists nothing", nil, nothing, behind, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			docs := checklistDocs{t, map[string]string{}}
			full := fullShape()
			store := &removalStore{took: takenItems{}}
			last := full
			for i, made := range tc.removals {
				version := uint64(4 + 3*i)
				last = full.edited(made)
				store.note(docs.doc(version-1, full))
				store.note(docs.doc(version, last))
			}
			head := docs.doc(9, last.edited(tc.head))
			store.note(head)
			dismissed, _ := store.took.withServerClears(tc.dismissed, tc.states, head.Version)
			got := []string{}
			for _, item := range restoreOf(store.took, head, dismissed) {
				got = append(got, strings.TrimSpace(item.ID+" "+nameOf(item)))
			}
			if want := append([]string{}, tc.want...); !slices.Equal(got, want) {
				t.Errorf("restoreOf = %q, want %q", got, want)
			}
		})
	}
}

func TestTakenItemsHoldEachItemOnceAtTheNewestRemoval(t *testing.T) {
	docs := checklistDocs{t, map[string]string{}}
	full := fullShape()
	removed := full.edited(func(s *checklistShape) {
		s.admins = without(s.admins, "ipad")
		delete(s.reads, "r-ipad")
		s.agents, s.delegations = nil, nil
	})
	store := &removalStore{took: takenItems{}}
	const last = 10
	for version := uint64(4); version <= last; version += 3 {
		store.note(docs.doc(version-1, full))
		store.note(docs.doc(version, removed))
	}
	want := []keys.WalkedItem{
		{ID: keys.RestoreServers, Name: "db1", Version: last}, {ID: keys.RestoreServers, Name: "web1", Version: last},
		{ID: keys.RestoreDevices, Name: "ipad", Version: last},
		{ID: keys.RestoreAgents, Name: "backup", Version: last}, {ID: keys.RestoreAgents, Name: "deploy", Version: last},
	}
	if got := store.took.items(); !slices.Equal(got, want) {
		t.Errorf("3 removals of the same things stored %+v, want each once at version %d: %+v", got, last, want)
	}
}

func nameOf(item restoreItem) string {
	if item.Name == nil {
		return ""
	}
	return *item.Name
}
