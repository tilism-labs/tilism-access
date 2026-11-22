package bundle

import (
	"cmp"
	"iter"
	"slices"
	"time"
)

type ActiveEntry struct {
	Record string
	Index  uint64
	Target Target
	// Origin is what a consolidated copy of the entry names in its `of`: the entry's own `of` when it has one, and its own
	// Record and Index otherwise. It is read 1 link back and never followed.
	Origin Ref
}

// ActiveEntriesAdmitted yields every entry in force by now among recs for the server of g, in the order of record ID and
// then of index, judged as [RevokeFromAdmitted] does. g must be the grants document whose keys signed the records, the
// head before a rotation, or a rotated key's records silently give nothing. A failure is yielded first and alone, and a
// caller must not consolidate when the first value is an error.
func ActiveEntriesAdmitted(g Grants, recs iter.Seq2[Stored, error], now time.Time) iter.Seq2[ActiveEntry, error] {
	return func(yield func(ActiveEntry, error) bool) {
		src := admittedSource(g, recs)
		w, err := newWalk(src.s, src)
		if err != nil {
			yield(ActiveEntry{}, err)
			return
		}
		var out []ActiveEntry
		err = w.active(now, func(a activeItem) bool {
			out = append(out, activeEntry(a))
			return true
		})
		if err != nil {
			yield(ActiveEntry{}, err)
			return
		}
		slices.SortFunc(out, func(a, b ActiveEntry) int {
			return cmp.Or(cmp.Compare(a.Record, b.Record), cmp.Compare(a.Index, b.Index))
		})
		for _, e := range out {
			if !yield(e, nil) {
				return
			}
		}
	}
}

// activeEntry copies the target, since the walk does not keep the record.
func activeEntry(a activeItem) ActiveEntry {
	e := ActiveEntry{Record: a.rec.id, Index: uint64(a.i), Target: a.rec.rev.Add.At(a.i), Origin: a.item().of} //nolint:gosec // an index is not negative
	if e.Origin == (Ref{}) {
		e.Origin = Ref{e.Record, e.Index}
	}
	return e
}
