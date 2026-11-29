package bundle

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// source gives a walk its records 1 at a time. A walk keeps nothing of a record beyond its slot, so a source that
// parses on demand holds 1 record where a slice holds them all.
type source interface {
	// scan calls fn with each record whose ID want accepts, until fn returns false. It asks want before it reads the
	// record, and fn must not keep the record.
	scan(want func(id string) bool, fn func(*Record) bool) error
}

type sliceSource struct {
	g    Grants
	recs []Record
}

// scan counts the signers of each record by the document of g, as [RevokeFrom] does for a stream, so that a retire signed
// by a key that has left the document counts for nothing in both.
func (ss sliceSource) scan(want func(string) bool, fn func(*Record) bool) error {
	var s *scope
	for i := range ss.recs {
		r := &ss.recs[i]
		if !r.rev.AppliesTo(ss.g) || !want(r.id) {
			continue
		}
		if r.keys != nil {
			if s == nil {
				sc := newScope(ss.g)
				s = &sc
			}
			r = s.counted(r)
		}
		if !fn(r) {
			break
		}
	}
	return nil
}

// sized is a source that can say how many records it may give, so that a walk allocates its slots once. A slice grown by
// append would hold the old array and the new one together while it copied, 2.25 times the final size at its peak.
type sized interface{ size() int }

func (ss sliceSource) size() int { return len(ss.recs) }

func every(string) bool { return true }

// idKey is the 32 bytes of a record ID. A string that is not an ID gets the hash of the string, so the lookups that
// take it still agree with each other.
func idKey(id string) [32]byte {
	var k [32]byte
	if !names.ValidPreviousHash(id) {
		return sha256.Sum256([]byte(id))
	}
	if _, err := hex.Decode(k[:], []byte(id[len("sha256:"):])); err != nil {
		panic("bundle: a validated ID is not hex")
	}
	return k
}

func idString(k [32]byte) string { return "sha256:" + hex.EncodeToString(k[:]) }

func sig8(n int) uint8 { return uint8(min(max(n, 0), 255)) }

type slot struct {
	id      [32]byte
	signers uint8
	items   uint8
	named   uint8
	flags   uint8
}

const (
	fRetire uint8 = 1 << iota
	fRetired
	// fOut is a record that the digest set leaves out ([Record.out]), which only [DigestWithRetirementsOf]'s walk holds:
	// it can be retired and its retires never act.
	fOut
)

// walk is the one place that decides which records an owner has retired and which entries count, so the render and the
// digest cannot disagree about a retire.
type walk struct {
	s     scope
	src   source
	slots []slot
	dup   bool
	// strays is set before the walk reads, by a caller that admits records the walk does not hold (see [strays]).
	strays *strays
	// track is set before the walk reads, by a caller that wants [walk.retirements]. It costs memory in proportion to the
	// retires and not to the records.
	track  bool
	acting []actingRetire
}

type actingRetire struct{ target, by string }

func newWalk(s scope, src source) (*walk, error) {
	w := &walk{s: s, src: src}
	return w, w.read()
}

func newTrackingWalk(s scope, src source) (*walk, error) {
	w := &walk{s: s, src: src, track: true}
	return w, w.read()
}

func newWalkWith(s scope, src source, out *strays) (*walk, error) {
	w := &walk{s: s, src: src, strays: out}
	return w, w.read()
}

func (w *walk) read() error {
	if n, ok := w.src.(sized); ok {
		w.slots = make([]slot, 0, n.size())
	}
	if err := w.src.scan(every, func(r *Record) bool { w.slots = append(w.slots, newSlot(w.s, r)); return true }); err != nil {
		return err
	}
	slices.SortFunc(w.slots, func(a, b slot) int {
		return cmp.Or(bytes.Compare(a.id[:], b.id[:]), cmp.Compare(a.flags&fOut, b.flags&fOut))
	})
	// A slot of the set sorts first among the slots of its ID, and a slot out of the set never repeats one, so a walk
	// refuses as a repeated ID only what [DigestOf] refuses.
	for i := 1; i < len(w.slots); i++ {
		w.dup = w.dup || w.slots[i].id == w.slots[i-1].id && w.slots[i].flags&fOut == 0
	}
	err := w.retire()
	if w.strays != nil {
		w.strays.settle()
	}
	return err
}

func newSlot(s scope, r *Record) slot {
	sl := slot{id: idKey(r.id), signers: sig8(r.signers), items: retirePrice(s, r.items)}
	if r.rev.Retire.Len() > 0 {
		sl.flags |= fRetire
	}
	if r.out {
		sl.flags |= fOut
	}
	return sl
}

// retirePrice is the price of a retire of a record whose entries are items: the most that any of them needs, and at
// least 1. It is never above the document's threshold.
func retirePrice(s scope, items []item) uint8 {
	price := uint8(1)
	for _, it := range items {
		price = max(price, sig8(s.need(it)))
	}
	return price
}

func (sl slot) retiredBy(named uint8) bool {
	return pays(named, sl.items, sl.flags&fRetire != 0)
}

// pays reports whether a retire of named signatures retires a record whose retire costs price: the record holds no
// retire, and the retire has the signatures that the record's most demanding entry needs.
func pays(named, price uint8, holdsRetire bool) bool {
	return named > 0 && !holdsRetire && named >= price
}

func (w *walk) find(k [32]byte) (lo, hi int) {
	lo, _ = slices.BinarySearchFunc(w.slots, k, func(s slot, k [32]byte) int { return bytes.Compare(s.id[:], k[:]) })
	for hi = lo; hi < len(w.slots) && w.slots[hi].id == k; hi++ {
	}
	return lo, hi
}

func (w *walk) slotOf(id string) *slot {
	if lo, hi := w.find(idKey(id)); lo < hi {
		return &w.slots[lo]
	}
	return nil
}

// retire sets fRetired on every record that a retire with the signatures it needs names, priced by the document now,
// never the one the record arrived under. A record that holds a retire is never retired, so an owner cannot cut away the
// retire that cut something else.
func (w *walk) retire() error {
	named := false
	err := w.src.scan(w.holdsRetire, func(r *Record) bool {
		if r.refused || r.out {
			return true
		}
		for _, id := range r.rev.Retire.All() {
			key := idKey(id)
			lo, hi := w.find(key)
			if lo == hi && w.strays != nil {
				w.strays.named = append(w.strays.named, namedBy{key, sig8(r.signers)})
			}
			for i := lo; i < hi; i++ {
				w.slots[i].named = max(w.slots[i].named, sig8(r.signers))
				named = true
				if w.track && w.slots[i].retiredBy(sig8(r.signers)) {
					w.acting = append(w.acting, actingRetire{target: id, by: r.id})
				}
			}
		}
		return true
	})
	if err != nil || !named {
		return err
	}
	for i := range w.slots {
		if sl := &w.slots[i]; sl.retiredBy(sl.named) {
			sl.flags |= fRetired
		}
	}
	return nil
}

// active calls fn for each entry that counts by now: its record is not retired and it has not expired, so what renders does
// not depend on whether a host kept a retired record's bytes. fn may not keep the record of the item.
func (w *walk) active(now time.Time, fn func(activeItem) bool) error {
	return w.src.scan(func(id string) bool { sl := w.slotOf(id); return sl != nil && sl.flags&fRetired == 0 }, func(r *Record) bool {
		for i, it := range r.items {
			if !it.expired(now) && !fn(activeItem{r, i}) {
				return false
			}
		}
		return true
	})
}

func (w *walk) holdsRetire(id string) bool {
	sl := w.slotOf(id)
	return sl != nil && sl.judgesRetires()
}

func (sl slot) judgesRetires() bool { return sl.flags&(fRetire|fOut) == fRetire }

func (w *walk) retired(id string) bool {
	sl := w.slotOf(id)
	return sl != nil && sl.flags&fRetired != 0
}

type withRecords struct {
	src  source
	recs []Record
}

func (w withRecords) scan(want func(string) bool, fn func(*Record) bool) error {
	stopped := false
	if err := w.src.scan(want, func(r *Record) bool {
		stopped = !fn(r)
		return !stopped
	}); err != nil || stopped {
		return err
	}
	for i := range w.recs {
		if want(w.recs[i].id) && !fn(&w.recs[i]) {
			break
		}
	}
	return nil
}

func (w withRecords) size() int {
	if s, ok := w.src.(sized); ok {
		return s.size() + len(w.recs)
	}
	return 0
}
