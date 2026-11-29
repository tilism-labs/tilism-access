package bundle

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
)

// maxTSMoves is how many times [PackCarry] moves its timestamp up by 1 to get past a record ID that it may not have.
const maxTSMoves = 16

type carryGroups struct {
	entries map[string][]Target
	retires map[string][]string
}

func (g carryGroups) scopes() []string {
	seen := map[string]bool{}
	for s := range g.entries {
		seen[s] = true
	}
	for s := range g.retires {
		seen[s] = true
	}
	return slices.SortedFunc(maps.Keys(seen), compareScopes)
}

func compareScopes(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == scopeTenant:
		return -1
	case b == scopeTenant:
		return 1
	}
	return cmp.Compare(a, b)
}

// PackCarry builds the records that sign again what keep accepts of a plan: in the listed record's scope when an item is carried on every server that scope reaches, and otherwise in 1
// `server:<name>` scope for each server it is carried on, so a carried record never reaches a server no one judged. Entries and retires go into separate records, because a record that holds a
// retire can't be retired. Keeping an item that the plan does not carry is [ErrInvalid].
func PackCarry(tenant string, plan Plan, keep func(id string, retire bool, index int) bool, ts uint64, taken func(id string) bool) ([]Revocation, error) {
	if keep == nil || taken == nil || ts == 0 {
		return nil, refuse(ErrInvalid, "a carry needs the owner's choice, the IDs that it may not take and a timestamp")
	}
	groups, err := groupCarried(plan, keep)
	if err != nil {
		return nil, err
	}
	for move := 0; move <= maxTSMoves; move++ {
		out, err := groups.pack(tenant, ts+uint64(move))
		if err != nil {
			return nil, err
		}
		clash, err := anyTaken(out, taken)
		if err != nil {
			return nil, err
		}
		if !clash {
			return out, nil
		}
	}
	return nil, refuse(ErrInvalid, "a record of the carry still has a listed ID after %d timestamps from %d", maxTSMoves+1, ts)
}

func groupCarried(plan Plan, keep func(string, bool, int) bool) (carryGroups, error) {
	g := carryGroups{entries: map[string][]Target{}, retires: map[string][]string{}}
	for _, d := range plan.Records {
		for i, e := range d.Entries {
			if !keep(d.ID, false, i) {
				continue
			}
			if !e.Carried {
				return carryGroups{}, notCarried(d.ID, "entry", i)
			}
			for _, scope := range d.carryScopes(e.CarryOn) {
				g.entries[scope] = append(g.entries[scope], e.Target)
			}
		}
		for i, r := range d.Retires {
			if !keep(d.ID, true, i) {
				continue
			}
			if !r.Carried {
				return carryGroups{}, notCarried(d.ID, "retire", i)
			}
			for _, scope := range d.carryScopes(r.CarryOn) {
				g.retires[scope] = append(g.retires[scope], r.Target)
			}
		}
	}
	return g, nil
}

func notCarried(id, noun string, i int) error {
	return refuse(ErrInvalid, "the owner keeps %s %d of record %s, which the plan does not carry", noun, i, id)
}

// carryScopes are the scopes that an item of d, carried on servers, goes into: d's own scope when the item keeps it, and
// 1 server scope for each of servers otherwise.
func (d DroppedRecord) carryScopes(servers []string) []string {
	if d.CoversScope(servers) {
		return []string{d.Scope}
	}
	scopes := make([]string, len(servers))
	for i, s := range servers {
		scopes[i] = scopeServerPrefix + s
	}
	return scopes
}

func (g carryGroups) pack(tenant string, ts uint64) ([]Revocation, error) {
	out := []Revocation{}
	for _, scope := range g.scopes() {
		if entries := g.entries[scope]; len(entries) > 0 {
			recs, err := packEntryList(KindRevokeOwner, tenant, scope, ts, entries)
			if err != nil {
				return nil, fmt.Errorf("scope %s: %w", scope, err)
			}
			out = append(out, recs...)
		}
		// A record of retires holds at most the 256 that 1 `sign-record` names, so that the batch and the `sign-record`
		// fallback sign the same records. 256 records of at most 65,536 bytes each also fit that call's 16,777,216
		// bytes.
		for chunk := range slices.Chunk(g.retires[scope], maxGroupIDs) {
			recs, err := packRetires(tenant, scope, ts, chunk)
			if err != nil {
				return nil, fmt.Errorf("scope %s: %w", scope, err)
			}
			out = append(out, recs...)
		}
	}
	return out, nil
}

func anyTaken(recs []Revocation, taken func(string) bool) (bool, error) {
	for i, r := range recs {
		_, raw, err := NewRevocationDraft(KindRevokeOwner, r)
		if err != nil {
			return false, fmt.Errorf("record %d: %w", i, err)
		}
		if taken(RecordID(raw)) {
			return true, nil
		}
	}
	return false, nil
}
