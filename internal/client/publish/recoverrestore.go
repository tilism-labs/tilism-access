package publish

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// restoreItem is 1 item of the checklist of what a removal took away that the owner sets up again. Name is nil for the items that
// name nothing: the CA, the break-glass key and the review.
type restoreItem struct {
	ID   string  `json:"id"`
	Name *string `json:"name"`
}

type RestoreItem = restoreItem

type keyRemoval struct{ change, before policydoc.Doc }

func removedAdminKey(before, change policydoc.Doc) bool {
	return len(droppedAdmins(before, change)) > 0
}

// droppedAdmins are the admin keys of before that change does not hold, by key and not by label.
func droppedAdmins(before, change policydoc.Doc) []policydoc.AdminKey {
	var dropped []policydoc.AdminKey
	kept := adminLines(change)
	for _, a := range before.AdminKeys.All() {
		if !slices.ContainsFunc(kept, func(line string) bool { return names.SameKey(a.Key, line) }) {
			dropped = append(dropped, a)
		}
	}
	return dropped
}

// checklistRow is the names that a removal took and the test that the head clears each; a row that names nothing takes [""]
// once. clearedBy reads only the head, so an item that a later version held again and a still later one dropped again stands.
type checklistRow struct {
	id        string
	took      func(r keyRemoval) []string
	clearedBy func(head policydoc.Doc, name string) bool
}

var checklistRows = []checklistRow{
	{keys.RestoreServers, serversTaken, func(head policydoc.Doc, name string) bool { _, ok := head.Hosts.Get(name); return !ok }},
	{keys.RestoreDevices, devicesTaken, holdsAdmin},
	{keys.RestoreAgents, agentsTaken, holdsAgent},
	{keys.RestoreCA, caTaken, func(head policydoc.Doc, _ string) bool { return head.RoutineCA != "" }},
	{keys.RestoreBreakGlass, breakGlassTaken, func(head policydoc.Doc, _ string) bool { return head.BreakGlass.Len() > 0 }},
}

// serversTaken are the servers that the policy of a device's removal lists: a version that dropped an admin key with its read
// key, or a recovery key. A `key remove` that drops a key that no read key leaves with names none.
func serversTaken(r keyRemoval) []string {
	if len(devicesTaken(r)) == 0 && !slices.ContainsFunc(droppedAdmins(r.before, r.change), func(a policydoc.AdminKey) bool { return a.Kind == policydoc.KindRecovery }) {
		return nil
	}
	return hostNames(r.change)
}

// serverTookIt is the clearing test of a server: its state is current or needs a look. A server that status did not read is not
// cleared.
func serverTookIt(states map[string]State, name string) bool {
	state := states[name]
	return state == StateCurrent || state == StateNeedsLook
}

// devicesTaken are the labels of the admin keys, other than recovery keys, that r dropped together with the read key whose
// device was that label. A move gives that read key to the new key first, so its old key names none.
func devicesTaken(r keyRemoval) []string {
	var labels []string
	for _, a := range droppedAdmins(r.before, r.change) {
		if a.Kind != policydoc.KindRecovery && readKeyDropped(r, a.Label) {
			labels = append(labels, a.Label)
		}
	}
	return labels
}

func readKeyDropped(r keyRemoval, label string) bool {
	for _, k := range r.before.ReadKeys.All() {
		if k.Device != label {
			continue
		}
		if !slices.ContainsFunc(readLines(r.change), func(line string) bool { return names.SameKey(k.Key, line) }) {
			return true
		}
	}
	return false
}

func agentsTaken(r keyRemoval) []string {
	var taken []string
	for a := range r.before.Agents.All() {
		if _, ok := r.change.Agents.Get(a.Name); !ok {
			taken = append(taken, a.Name)
		}
	}
	for d := range r.before.Delegations.All() {
		if _, ok := r.change.Delegations.Get(d.Name); !ok {
			taken = append(taken, d.Name)
		}
	}
	return taken
}

func caTaken(r keyRemoval) []string {
	if r.before.RoutineCA != "" && r.change.RoutineCA == "" {
		return []string{""}
	}
	return nil
}

func breakGlassTaken(r keyRemoval) []string {
	if r.before.BreakGlass.Len() > 0 && r.change.BreakGlass.Len() == 0 {
		return []string{""}
	}
	return nil
}

type itemKey struct{ id, name string }

// takenItems are the checklist items that the walk's removals took, each at the newest version that took it, cleared only
// against the head, so 2 devices that polled at other versions list the same items. [keys.MaxWalkedItems] bounds its size.
type takenItems map[itemKey]uint64

func takenItemsOf(items []keys.WalkedItem) takenItems {
	o := takenItems{}
	for _, it := range items {
		o[itemKey{it.ID, it.Name}] = it.Version
	}
	return o
}

func (o takenItems) take(r keyRemoval) {
	for _, row := range checklistRows {
		for _, name := range row.took(r) {
			key := itemKey{row.id, name}
			o[key] = max(o[key], r.change.Version)
		}
	}
}

// dropUnlisted deletes each server item whose server doc does not list, because a server that a version stopped listing and a
// later one lists again was added after that removal. Every other item must stay while the head does not hold it again.
func (o takenItems) dropUnlisted(doc policydoc.Doc) {
	maps.DeleteFunc(o, func(key itemKey, _ uint64) bool {
		if key.id != keys.RestoreServers {
			return false
		}
		_, listed := doc.Hosts.Get(key.name)
		return !listed
	})
}

// withServerClears returns dismissed with a dismissal, at version, of each server item of o whose server took the change, and the
// names of the servers whose dismissal is new or higher. The dismissal outlives the walk, so a dropped walk cannot bring a cleared
// server back.
func (o takenItems) withServerClears(dismissed []keys.Dismissal, states map[string]State, version uint64) (all []keys.Dismissal, recorded []string) {
	scratch := keys.State{Dismissed: slices.Clone(dismissed)}
	for _, key := range o.sorted() {
		if key.id == keys.RestoreServers && serverTookIt(states, key.name) && scratch.Dismiss(key.id, key.name, version) {
			recorded = append(recorded, key.name)
		}
	}
	return scratch.Dismissed, recorded
}

// sorted returns the keys of o by id in the order of [checklistRows], and by name within an id.
func (o takenItems) sorted() []itemKey {
	return slices.SortedFunc(maps.Keys(o), func(a, b itemKey) int {
		return cmp.Or(cmp.Compare(rowIndex(a.id), rowIndex(b.id)), strings.Compare(a.name, b.name))
	})
}

func (o takenItems) items() []keys.WalkedItem {
	order := o.sorted()
	items := make([]keys.WalkedItem, 0, len(order))
	for _, key := range order {
		items = append(items, keys.WalkedItem{ID: key.id, Name: key.name, Version: o[key]})
	}
	return items
}

func rowIndex(id string) int {
	return slices.IndexFunc(checklistRows, func(row checklistRow) bool { return row.id == id })
}

func rowOf(id string) checklistRow { return checklistRows[rowIndex(id)] }

func holdsAdmin(doc policydoc.Doc, label string) bool {
	for _, a := range doc.AdminKeys.All() {
		if a.Label == label {
			return true
		}
	}
	return false
}

func holdsAgent(doc policydoc.Doc, name string) bool {
	_, agent := doc.Agents.Get(name)
	_, delegation := doc.Delegations.Get(name)
	return agent || delegation
}

// restoreOf lists the items of o whose clearing test fails against head ([checklistRow.clearedBy]), less this device's
// dismissals. An item stands while the newest removal that took it is above the version that it was dismissed for. The items
// come in the order of the ids and by name within an id, and the list is never nil.
func restoreOf(o takenItems, head policydoc.Doc, dismissed []keys.Dismissal) []restoreItem {
	hidden := map[itemKey]uint64{}
	for _, d := range dismissed {
		key := itemKey{d.ID, d.Name}
		hidden[key] = max(hidden[key], d.Version)
	}
	items := []restoreItem{}
	for _, key := range o.sorted() {
		if o[key] <= hidden[key] || rowOf(key.id).clearedBy(head, key.name) {
			continue
		}
		item := restoreItem{ID: key.id}
		if keys.RestoreItemNamed(key.id) {
			item.Name = &key.name
		}
		items = append(items, item)
	}
	return items
}
