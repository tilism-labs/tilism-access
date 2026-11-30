package bundle

import (
	"bytes"
	"cmp"
	"slices"
	"time"
)

// strays are the facts that a walk reads from its retires about records that it does not hold, which the records admitted
// after it need.
type strays struct {
	named []namedBy
}

type namedBy struct {
	id      [32]byte
	signers uint8
}

func (st *strays) settle() {
	slices.SortFunc(st.named, func(a, b namedBy) int {
		return cmp.Or(bytes.Compare(a.id[:], b.id[:]), cmp.Compare(b.signers, a.signers))
	})
	st.named = slices.CompactFunc(st.named, func(a, b namedBy) bool { return a.id == b.id })
}

func (st *strays) retiresBy(k [32]byte) uint8 {
	i, ok := slices.BinarySearchFunc(st.named, k, func(n namedBy, k [32]byte) int { return bytes.Compare(n.id[:], k[:]) })
	if !ok {
		return 0
	}
	return st.named[i].signers
}

// capState counts the entries in force of the capped roles, for [capRun] and for a [Readmitter] that keeps it between
// batches. An entry counts as any other does, even when it repeats one in force, so a role costs 1 integer.
type capState struct {
	s      scope
	now    time.Time
	w      *walk
	counts map[string]int
}

func newCapState(s scope, src source, now time.Time, out *strays) (*capState, error) {
	w, err := newWalkWith(s, src, out)
	if err != nil {
		return nil, err
	}
	return &capState{s: s, now: now, w: w, counts: map[string]int{}}, nil
}

// retired reports whether an owner has retired the record: by its slot when the walk held it, and otherwise by the retires
// that named its ID, which the walk kept as [strays].
func (cs *capState) retired(r *Record) bool {
	if sl := cs.w.slotOf(r.id); sl != nil {
		return sl.flags&fRetired != 0
	}
	if cs.w.strays == nil {
		return false
	}
	sl := newSlot(cs.s, r)
	return sl.retiredBy(cs.w.strays.retiresBy(sl.id))
}

// load counts the entries in force of the held records for the roles that wants accepts. Records in notYet are not counted
// until [capState.try] admits them, and the entries of the IDs in dups count once.
func (cs *capState) load(wants func(role string) bool, notYet, dups map[string]bool) error {
	type entry struct {
		id string
		i  int
	}
	seen := map[entry]bool{}
	return cs.w.active(cs.now, func(a activeItem) bool {
		r := a.rec
		if !wants(r.rev.Role) || notYet[r.id] {
			return true
		}
		if at := (entry{r.id, a.i}); dups[r.id] {
			if seen[at] {
				return true
			}
			seen[at] = true
		}
		cs.counts[r.rev.Role]++
		return true
	})
}

// try adds the entries in force of r, which is not held, and gives its verdict: [ErrCap] and no trace of r when its role
// would count more entries than its cap, and nil, with r counted, when it fits.
func (cs *capState) try(r *Record) error {
	role := r.rev.Role
	n := cs.counts[role] + cs.inForce(r)
	if limit := roleCap(role); n > limit {
		return refuse(ErrCap, "%d entries in force for the role %s, over its cap of %d", n, quote([]byte(role)), limit)
	}
	cs.counts[role] = n
	return nil
}

// add counts the entries in force of r, which is not held, whatever its role's cap: r is a record that the cap never
// refuses.
func (cs *capState) add(r *Record) { cs.counts[r.rev.Role] += cs.inForce(r) }

func (cs *capState) inForce(r *Record) int {
	if cs.retired(r) {
		return 0
	}
	n := 0
	for _, it := range r.items {
		if !it.expired(cs.now) {
			n++
		}
	}
	return n
}
