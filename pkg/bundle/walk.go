package bundle

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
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

// scan counts the signers of each record by the document of g, as [RevokeFrom] does for a stream, so that a clear or a
// retire signed by a key that has left the document counts for nothing in both.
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
			cp := *r
			role, _ := s.roleKeys(r.rev.Role)
			cp.signers, r = countKeys(role, r.keys), &cp
			if cp.rev.Role == "owner" {
				cp.refused = !s.holds(cp.rev, cp.items, cp.signers)
			}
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
	off     uint32
	n       uint16
	signers uint8
	items   uint8
	named   uint8
	flags   uint8
}

const (
	fClear uint8 = 1 << iota
	fRetire
	fRetired
)

// walk is the one place that decides which records an owner has retired, which entries a clear ends, and which entries
// count, so the render and the digest cannot disagree about a retire or a clear.
type walk struct {
	s     scope
	src   source
	slots []slot
	bits  []uint64
	nbits uint32
	dup   bool
	// strays is set before the walk reads, by a caller that admits records the walk does not hold (see [strays]).
	strays *strays
}

func newWalk(s scope, src source) (*walk, error) {
	w := &walk{s: s, src: src}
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
	if err := w.src.scan(every, func(r *Record) bool { w.add(r); return true }); err != nil {
		return err
	}
	slices.SortFunc(w.slots, func(a, b slot) int { return bytes.Compare(a.id[:], b.id[:]) })
	for i := 1; i < len(w.slots); i++ {
		w.dup = w.dup || w.slots[i].id == w.slots[i-1].id
	}
	err := w.retire()
	if w.strays != nil {
		w.strays.settle()
	}
	return err
}

func (w *walk) add(r *Record) {
	sl := newSlot(w.s, r, func(i int) { w.setBit(w.nbits + uint32(i)) }, func(n uint16) { //nolint:gosec // an index is below the entries of the record
		for uint64(len(w.bits))*64 < uint64(w.nbits)+uint64(n) {
			w.bits = append(w.bits, 0)
		}
	})
	sl.off = w.nbits
	w.nbits += uint32(sl.n)
	w.slots = append(w.slots, sl)
}

// newSlot is the slot of r, except for its off. grow is called first with the number of entries, and wide for each
// entry that a clear of needs more than 1 admin key; both may be nil.
func newSlot(s scope, r *Record, wide func(i int), grow func(n uint16)) slot {
	sl := slot{id: idKey(r.id), n: uint16(min(len(r.items), 1<<16-1)), signers: sig8(r.signers), items: 1}
	if r.rev.Clear.Len() > 0 {
		sl.flags |= fClear
	}
	if r.rev.Retire.Len() > 0 {
		sl.flags |= fRetire
	}
	if grow != nil {
		grow(sl.n)
	}
	for i := range int(sl.n) {
		if need := s.need(r.items[i]); need > 1 {
			if wide != nil {
				wide(i)
			}
			sl.items = max(sl.items, sig8(need))
		}
	}
	return sl
}

func (sl slot) retiredBy(named uint8) bool {
	return named > 0 && sl.flags&(fRetire|fClear) == 0 && named >= sl.items
}

func (w *walk) setBit(i uint32) { w.bits[i/64] |= 1 << (i % 64) }

func (w *walk) bit(i uint32) bool { return w.bits[i/64]&(1<<(i%64)) != 0 }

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

// retire sets fRetired on every record that a retire with the signatures it needs names, priced by the document now, never the one the record arrived under. A
// record that holds a retire is never retired, so an owner cannot cut away the retire that cut something else.
func (w *walk) retire() error {
	named := false
	err := w.src.scan(func(id string) bool { sl := w.slotOf(id); return sl != nil && sl.flags&fRetire != 0 }, func(r *Record) bool {
		if r.refused {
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
	return w.src.scan(func(id string) bool {
		sl := w.slotOf(id)
		return sl != nil && sl.named > 0 && sl.flags&(fRetire|fClear) == fClear
	}, func(r *Record) bool {
		sl := w.slotOf(r.id)
		if sl == nil {
			return true
		}
		need := max(int(sl.items), r.signers)
		var missing [][32]byte
		for _, c := range r.rev.Clear.All() {
			key := idKey(c.Record)
			if lo, hi := w.find(key); lo < hi && c.Index < uint64(w.slots[lo].n) {
				if w.bit(w.slots[lo].off + uint32(c.Index)) { //nolint:gosec // the index is below the entries of the record
					need = max(need, w.s.threshold())
				}
			} else {
				need = max(need, w.s.threshold())
				if lo == hi {
					missing = append(missing, key)
				}
			}
		}
		lo, hi := w.find(idKey(r.id))
		for i := lo; i < hi; i++ {
			switch {
			case int(w.slots[i].named) >= need:
				w.slots[i].flags |= fRetired
			case w.strays != nil:
				w.strays.watch = append(w.strays.watch, missing...)
			}
		}
		return true
	})
}

func (w *walk) retired(id string) bool {
	sl := w.slotOf(id)
	return sl != nil && sl.flags&fRetired != 0
}

type cleared struct {
	id      [32]byte
	index   uint16
	signers uint8
}

type clearedHeld struct {
	slot    uint32
	index   uint16
	signers uint8
}

// active calls fn for each entry that counts by now: no clear with the signatures it needs ends it and its record is not
// retired, so what renders does not depend on whether a host kept a retired record's bytes. fn may not keep the record
// of the item.
func (w *walk) active(now time.Time, fn func(activeItem) bool) error {
	ct, err := w.clears()
	if err != nil {
		return err
	}
	return w.activeBy(ct, now, fn)
}

func (w *walk) activeBy(ct clearTable, now time.Time, fn func(activeItem) bool) error {
	return w.src.scan(func(id string) bool { sl := w.slotOf(id); return sl != nil && sl.flags&fRetired == 0 }, func(r *Record) bool {
		for i := range r.items {
			if ct.inForce(r, i, now) && !fn(activeItem{r, i}) {
				return false
			}
		}
		return true
	})
}

// clearTable holds the most signatures of any clear of each entry that a clear names, from records that are not retired. A
// clear of a record the walk does not hold is kept by its ID, so it ends the entries once the target arrives.
type clearTable struct {
	w         *walk
	elsewhere []cleared
	here      []clearedHeld
}

func cmpElse(a, b cleared) int {
	return cmp.Or(bytes.Compare(a.id[:], b.id[:]), cmp.Compare(a.index, b.index))
}
func cmpHere(a, b clearedHeld) int {
	return cmp.Or(cmp.Compare(a.slot, b.slot), cmp.Compare(a.index, b.index))
}

func (w *walk) clears() (clearTable, error) {
	ct := clearTable{w: w}
	err := w.src.scan(func(id string) bool {
		sl := w.slotOf(id)
		return sl != nil && sl.flags&(fClear|fRetired) == fClear
	}, func(r *Record) bool {
		if r.refused {
			return true
		}
		for _, c := range r.rev.Clear.All() {
			if c.Index >= 1<<16 {
				continue
			}
			key := idKey(c.Record)
			lo, hi := w.find(key)
			if lo == hi {
				ct.elsewhere = append(ct.elsewhere, cleared{key, uint16(c.Index), sig8(r.signers)})
			}
			for i := lo; i < hi; i++ {
				ct.here = append(ct.here, clearedHeld{uint32(i), uint16(c.Index), sig8(r.signers)}) //nolint:gosec // a slot is below the records held
			}
		}
		return true
	})
	if err != nil {
		return ct, err
	}
	slices.SortFunc(ct.elsewhere, func(a, b cleared) int { return cmp.Or(cmpElse(a, b), cmp.Compare(b.signers, a.signers)) })
	ct.elsewhere = slices.CompactFunc(ct.elsewhere, func(a, b cleared) bool { return cmpElse(a, b) == 0 }) // the most signers first
	slices.SortFunc(ct.here, func(a, b clearedHeld) int { return cmp.Or(cmpHere(a, b), cmp.Compare(b.signers, a.signers)) })
	ct.here = slices.CompactFunc(ct.here, func(a, b clearedHeld) bool { return cmpHere(a, b) == 0 })
	return ct, nil
}

func (c clearTable) by(ref Ref) int {
	if ref.Index >= 1<<16 {
		return -1
	}
	key, index := idKey(ref.Record), uint16(ref.Index)
	if lo, hi := c.w.find(key); lo < hi {
		i, ok := slices.BinarySearchFunc(c.here, clearedHeld{slot: uint32(lo), index: index}, cmpHere) //nolint:gosec // a slot is below the records held
		if !ok {
			return -1
		}
		return int(c.here[i].signers)
	}
	i, ok := slices.BinarySearchFunc(c.elsewhere, cleared{id: key, index: index}, cmpElse)
	if !ok {
		return -1
	}
	return int(c.elsewhere[i].signers)
}

// inForce reports whether entry i of r has not expired by now and no clear with the signatures it needs names it or the
// entry it consolidates. Whether the record of r is retired is for the caller.
func (c clearTable) inForce(r *Record, i int, now time.Time) bool {
	it := r.items[i]
	if it.expired(now) {
		return false
	}
	need := c.w.s.need(it)
	if c.by(Ref{r.id, uint64(i)}) >= need { //nolint:gosec // an index is not negative
		return false
	}
	return it.of == (Ref{}) || c.by(it.of) < need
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

func (c content) hash() [32]byte {
	h := sha256.New()
	var b [8]byte
	number := func(n uint64) {
		binary.BigEndian.PutUint64(b[:], n)
		h.Write(b[:])
	}
	text := func(s string) {
		number(uint64(len(s)))
		_, _ = io.WriteString(h, s)
	}
	number(uint64(c.kind))
	text(c.key)
	text(c.ca)
	number(c.serial)
	text(c.id)
	text(c.principal)
	text(c.command)
	number(uint64(c.notAfter)) //nolint:gosec // the bits are hashed
	return [32]byte(h.Sum(nil))
}
