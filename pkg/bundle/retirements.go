package bundle

import (
	"iter"
	"maps"
	"slices"
)

type Retirement struct {
	Target string
	// By are the IDs of the records that hold a retire of Target that acts, in ascending order and each once.
	By []string
}

// RetirementsFrom is each record of recs that a retire ends for the server of g, with the records whose retires act on
// it, in ascending order of Target. recs is read up to 4 times and must give the same records each time. A record that
// does not load, or whose bytes do not hash to its ID, wraps [ErrUnloadable], and a store that gives 1 ID twice is
// [ErrDuplicateID].
func RetirementsFrom(g Grants, recs iter.Seq2[Stored, error]) ([]Retirement, error) {
	src := newStoredSource(newScope(g), recs)
	w, err := newWalk(src.s, src)
	if err != nil {
		return nil, err
	}
	if w.dup {
		return nil, refuse(ErrDuplicateID, "a record is held twice")
	}
	by := map[string][]string{}
	if err := w.actingRetires(func(target, retire string) { by[target] = append(by[target], retire) }); err != nil {
		return nil, err
	}
	out := make([]Retirement, 0, len(by))
	for _, target := range slices.Sorted(maps.Keys(by)) {
		ids := by[target]
		slices.Sort(ids)
		out = append(out, Retirement{Target: target, By: slices.Compact(ids)})
	}
	return out, nil
}
