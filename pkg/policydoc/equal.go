package policydoc

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// SameGrant reports whether a and b give the same access: every field the same once an absent ttl_s of a routine grant
// reads as [DefaultTTL], with an envelope's commands compared as a set.
func SameGrant(a, b Grant) bool {
	ka, errA := meaningKey(a)
	kb, errB := meaningKey(b)
	return errA == nil && errB == nil && ka == kb
}

func meaningKey(g Grant) (string, error) {
	m := meaningOf(g)
	raw, err := canon.Encode(&m)
	return string(raw), err
}

// meaningOf is g with each field that it leaves to a default written out, and its envelope commands sorted and each once.
func meaningOf(g Grant) Grant {
	if g.Kind() == RoutineGrant {
		g.TTL = routineTTL(g)
	}
	if g.Commands.Len() > 0 {
		cmds := make([]string, 0, g.Commands.Len())
		for _, c := range g.Commands.All() {
			cmds = append(cmds, c)
		}
		slices.Sort(cmds)
		g.Commands = NewList(slices.Compact(cmds)...)
	}
	return g
}

// CheckNoNewSameGrant refuses grants in which 2 or more give the same access ([SameGrant]) unless held, the head's grants,
// holds each of them byte for byte, a copy for each copy. The refusal is [ErrInvalid] at the first such grant, in the
// document's order, that no copy left in the head carries. A reader never calls it.
func CheckNoNewSameGrant(grants, held List[Grant]) error {
	left := make(map[string]int, held.Len())
	for _, g := range held.All() {
		raw, err := canon.Encode(&g)
		if err != nil {
			return err
		}
		left[string(raw)]++
	}
	type entry struct{ key, raw string }
	entries := make([]entry, grants.Len())
	group := make(map[string][]int, grants.Len())
	for i, g := range grants.All() {
		at := canon.PathIndex("grants", i)
		key, err := meaningKey(g)
		if err != nil {
			return canon.At(at, err)
		}
		raw, err := canon.Encode(&g)
		if err != nil {
			return canon.At(at, err)
		}
		entries[i] = entry{key, string(raw)}
		group[key] = append(group[key], i)
	}
	for i, e := range entries {
		same := group[e.key]
		if len(same) < 2 {
			continue
		}
		if left[e.raw] > 0 {
			left[e.raw]--
			continue
		}
		other := same[0]
		if other == i {
			other = same[1]
		}
		return refuseAt(canon.PathIndex("grants", i), ErrInvalid, "gives the same access as grants[%d]", other)
	}
	return nil
}
