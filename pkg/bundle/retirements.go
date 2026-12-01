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
// it, in ascending order of Target. recs is read up to 3 times and must give the same records each time. A record that
// does not load, or whose bytes do not hash to its ID, wraps [ErrUnloadable], and a store that gives 1 ID twice is
// [ErrDuplicateID].
func RetirementsFrom(g Grants, recs iter.Seq2[Stored, error]) ([]Retirement, error) {
	src := newStoredSource(newScope(g), recs)
	w, err := newTrackingWalk(src.s, src)
	if err != nil {
		return nil, err
	}
	if w.dup {
		return nil, refuse(ErrDuplicateID, "a record is held twice")
	}
	return w.retirements(w.retiredIDs())
}

// RetireNeed is what a retire of rev needs under g: price is the most admin signatures that any entry of rev needs and at
// least 1, cut is whether an entry names an admin or break-glass key of g, and admin says, entry by entry, which entries
// touch admin access. A record that holds a retire is never retired, which the caller tests on rev.
func RetireNeed(g Grants, rev Revocation) (price int, cut bool, admin []bool, err error) {
	items, err := newItems(rev)
	if err != nil {
		return 0, false, nil, err
	}
	s := newScope(g)
	admin = make([]bool, len(items))
	for i, it := range items {
		admin[i] = s.touches(it)
		cut = cut || it.kind == tKey && admin[i]
	}
	return int(retirePrice(s, items)), cut, admin, nil
}

// retirements is each target that the walk retires, with the records whose retires act on it, and needs a tracking
// walk. The targets must be exactly retired, or it fails with [ErrInvalid] and gives no result, so that a disagreement
// is an error and not a wrong held mark.
func (w *walk) retirements(retired [][32]byte) ([]Retirement, error) {
	by := map[string][]string{}
	for _, a := range w.acting {
		by[a.target] = append(by[a.target], a.by)
	}
	out := make([]Retirement, 0, len(by))
	for _, target := range slices.Sorted(maps.Keys(by)) {
		ids := by[target]
		slices.Sort(ids)
		out = append(out, Retirement{Target: target, By: slices.Compact(ids)})
	}
	if err := checkTargets(retired, out); err != nil {
		return nil, err
	}
	return out, nil
}

// retiredIDs are the IDs of the records that the walk retired, in the digest set or out of it, in ascending order and
// each once.
func (w *walk) retiredIDs() [][32]byte {
	var ids [][32]byte
	for i := range w.slots {
		if w.slots[i].flags&fRetired != 0 {
			ids = append(ids, w.slots[i].id)
		}
	}
	return slices.Compact(ids)
}

// retireHolders are the IDs of the records of the digest set that hold a retire, whether or not it acts, in ascending
// order.
func (w *walk) retireHolders() []string {
	var ids []string
	for i := range w.slots {
		if w.slots[i].judgesRetires() {
			ids = append(ids, idString(w.slots[i].id))
		}
	}
	return ids
}

// checkTargets fails with [ErrInvalid] unless the targets of rets are exactly retired. The walk's 2 judgments of a retire
// agree only because the price test is monotone in the signatures, and this check holds them together should a later
// change break that.
func checkTargets(retired [][32]byte, rets []Retirement) error {
	if len(retired) != len(rets) {
		return refuse(ErrInvalid, "the walk retired %d records and %d have a retire that acts", len(retired), len(rets))
	}
	for i, id := range retired {
		if rets[i].Target != idString(id) {
			return refuse(ErrInvalid, "the walk retired %s and the retire that acts is of %s", idString(id), rets[i].Target)
		}
	}
	return nil
}
