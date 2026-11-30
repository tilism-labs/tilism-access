package policy

import (
	"maps"
	"slices"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Each of these kinds is its own, so that none shares an identity with a principal of [gives].
const (
	adminKeyKind     = "admin-key"
	emergencyKeyKind = "emergency-key"
)

// Removal is 1 thing that a server's applied grants document gives and the owner's later document of that server does not.
// Unrevocable is set for an admin key or an emergency key of the applied document, because a host skips every revocation
// entry that names such a key while its document lists it.
type Removal struct {
	Words       string
	Unrevocable bool
}

// Withheld is what applied gives and head does not, sorted by identity: what a host that runs applied, and refused a document
// on the way to head, still gives that the owner removed. A changed item is a removal only when the applied version gives
// more than the head's.
func Withheld(applied, head bundle.Grants) ([]Removal, error) {
	had, err := withheldFacts(applied)
	if err != nil {
		return nil, err
	}
	now, err := withheldFacts(head)
	if err != nil {
		return nil, err
	}
	versions := map[string][]fact{}
	for _, g := range now {
		if g.subject != "" {
			versions[g.subject] = append(versions[g.subject], g)
		}
	}
	var out []Removal
	for _, id := range slices.Sorted(maps.Keys(had)) {
		if _, kept := now[id]; kept {
			continue
		}
		f := had[id]
		if f.narrows != nil && slices.ContainsFunc(versions[f.subject], func(g fact) bool { return f.narrows(g.value) }) {
			continue
		}
		out = append(out, Removal{Words: f.words, Unrevocable: f.kind == adminKeyKind || f.kind == emergencyKeyKind})
	}
	return out, nil
}

func withheldFacts(g bundle.Grants) (facts, error) {
	out, err := gives(g)
	if err != nil {
		return nil, err
	}
	b := newCollector()
	for a := range g.Accounts.All() {
		for d := range a.Value.Delegated.All() {
			for _, p := range d.Value.All() {
				b.put("the login "+Verbatim(p)+" on account "+Verbatim(a.Name)+" that the delegation "+Verbatim(d.Name)+" added", "delegated", a.Name, d.Name, p)
			}
		}
	}
	for _, k := range g.AdminKeys.All() {
		b.put("the admin key "+fingerprint(k), adminKeyKind, fingerprint(k))
	}
	for _, k := range g.BreakGlass.All() {
		b.put("the emergency key "+fingerprint(k), emergencyKeyKind, fingerprint(k))
	}
	for _, k := range g.ReadKeys.All() {
		b.put("the read key "+fingerprint(k), "read-key", fingerprint(k))
	}
	for _, k := range g.SyncKeys.All() {
		b.put("the coordination service's sync key "+fingerprint(k), "sync-key", fingerprint(k))
	}
	if g.NarrowingKey != "" {
		b.put("the coordination service's narrowing key "+fingerprint(g.NarrowingKey), "narrowing-key", fingerprint(g.NarrowingKey))
	}
	if g.RoutineCA != "" {
		b.put("the routine CA "+fingerprint(g.RoutineCA), "routine-ca", fingerprint(g.RoutineCA))
	}
	maps.Copy(out, b.facts)
	return out, nil
}
