package bundle

import (
	"bytes"
	"cmp"
	"slices"
	"time"
)

// entryKey names 1 entry of 1 record: the key of the record's ID and the position of the entry in its add list. A record
// holds at most 1,000 entries, so the position fits 2 bytes.
type entryKey struct {
	rec   [32]byte
	index uint16
}

func entryOf(id string, i int) entryKey { return entryKey{idKey(id), uint16(i)} } //nolint:gosec // an index is below 1,000

// ofKey is the entry that this entry consolidates, or false for an entry with no `of` or one at a position that no record
// has.
func (it item) ofKey() (entryKey, bool) {
	if it.of == (Ref{}) || it.of.Index >= 1<<16 {
		return entryKey{}, false
	}
	return entryKey{idKey(it.of.Record), uint16(it.of.Index)}, true
}

// roleCount is how many entries of 1 role are in force, as the cap counts them. An entry that consolidates another under
// a new key (its `of`) counts by the original's ref when the original's record is held and the 2 say the same thing, so
// entries that name the same original count once.
type roleCount struct {
	name   string
	limit  int
	plain  int
	shared map[entryKey]int
}

func (c *roleCount) n() int { return c.plain + len(c.shared) }

type waitingCopy struct {
	at   entryKey
	hash [32]byte
	of   uint16
	rc   *roleCount
}

type entryInfo struct {
	role  string
	hash  [32]byte
	alive bool
	of    entryKey
	hasOf bool
}

// strays are the facts that a walk reads from its retires and clears about records that it does not hold, which the
// records admitted after it need.
type strays struct {
	named []namedBy
	// watch are the IDs, in order, of records that are not held and that a clear of a record with a retire naming it
	// names. While its target is missing the record's retire price is admin_threshold, so a target that arrives can lower
	// it and retire the record.
	watch [][32]byte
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
	slices.SortFunc(st.watch, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	st.watch = slices.Compact(st.watch)
}

func (st *strays) retiresBy(k [32]byte) uint8 {
	i, ok := slices.BinarySearchFunc(st.named, k, func(n namedBy, k [32]byte) int { return bytes.Compare(n.id[:], k[:]) })
	if !ok {
		return 0
	}
	return st.named[i].signers
}

func (st *strays) watches(k [32]byte) bool {
	_, ok := slices.BinarySearchFunc(st.watch, k, func(w [32]byte, k [32]byte) int { return bytes.Compare(w[:], k[:]) })
	return ok
}

type origins interface {
	entry(k entryKey) (entryInfo, bool, error)
}

// capState counts the entries in force of the capped roles, for [capRun] and for a [Readmitter] that keeps it between
// batches. [capState.try] gives each record admitted after [capState.load] the verdict that the cap gives when the held
// records, the ones admitted since, and the record are counted.
type capState struct {
	s        scope
	now      time.Time
	w        *walk
	ct       clearTable
	roles    map[string]*roleCount
	pending  map[[32]byte][]waitingCopy
	pendingN int
	origin   origins
}

const (
	sharedRefBytes   = 96
	waitingCopyBytes = 128
)

func (cs *capState) bytes() int {
	n := cs.pendingN * waitingCopyBytes
	for _, rc := range cs.roles {
		n += len(rc.shared) * sharedRefBytes
	}
	return n
}

func newCapState(s scope, src source, now time.Time, out *strays) (*capState, error) {
	w, err := newWalkWith(s, src, out)
	if err != nil {
		return nil, err
	}
	ct, err := w.clears()
	if err != nil {
		return nil, err
	}
	return &capState{s: s, now: now, w: w, ct: ct, roles: map[string]*roleCount{}, pending: map[[32]byte][]waitingCopy{}}, nil
}

func (cs *capState) role(name string) *roleCount {
	rc, ok := cs.roles[name]
	if !ok {
		rc = &roleCount{name: name, limit: roleCap(name)}
		cs.roles[name] = rc
	}
	return rc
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
	sl := newSlot(cs.s, r, nil, nil)
	return sl.retiredBy(cs.w.strays.retiresBy(sl.id))
}

func (cs *capState) infoOf(r *Record, j int) entryInfo {
	it := r.items[j]
	info := entryInfo{role: r.rev.Role, hash: it.content().hash(), alive: !cs.retired(r) && cs.ct.inForce(r, j, cs.now)}
	info.of, info.hasOf = it.ofKey()
	return info
}

func (cs *capState) resolves(role string, hash [32]byte, of entryKey) (bool, error) {
	info, ok, err := cs.origin.entry(of)
	return ok && info.role == role && info.hash == hash, err
}

func (cs *capState) occupied(k entryKey) (bool, error) {
	info, ok, err := cs.origin.entry(k)
	if err != nil || !ok || !info.alive {
		return false, err
	}
	if !info.hasOf {
		return true, nil
	}
	copied, err := cs.resolves(info.role, info.hash, info.of)
	return !copied, err
}

type wasOrigins struct {
	was      map[entryKey]entryInfo
	at       map[[32]byte]int
	admitted []bool
	cur      int
}

func (o *wasOrigins) notHeld(rec [32]byte) bool {
	if len(o.at) == 0 {
		return false
	}
	j, ok := o.at[rec]
	return ok && !o.admitted[j] && o.cur != j
}

func (o *wasOrigins) entry(k entryKey) (entryInfo, bool, error) {
	info, ok := o.was[k]
	return info, ok && info.role != "" && !o.notHeld(k.rec), nil
}

type waitingFor struct {
	waitingCopy
	rec [32]byte
}

// load counts the entries in force of the records that the walk of cs holds, for the roles that wants accepts, and skips
// the records that wo does not hold yet. It reads src twice more, and the IDs in dups count once.
func (cs *capState) load(src source, wo *wasOrigins, wants func(role string) bool, notYet []Record, dups map[string]bool) error {
	named := map[entryKey]entryInfo{}
	copies, err := cs.countEntries(wo, wants, dups, named)
	if err != nil {
		return err
	}
	for i := range notYet {
		r := &notYet[i]
		if cs.retired(r) {
			continue
		}
		for j := range r.items {
			if of, ok := r.items[j].ofKey(); ok && cs.ct.inForce(r, j, cs.now) {
				named[of] = entryInfo{}
			}
		}
	}
	if err := cs.readOriginals(src, named); err != nil {
		return err
	}
	wo.was, cs.origin = named, wo
	return cs.settle(copies, wants)
}

func (cs *capState) countEntries(wo *wasOrigins, wants func(role string) bool, dups map[string]bool, named map[entryKey]entryInfo) ([]waitingFor, error) {
	var copies []waitingFor
	seen := map[entryKey]bool{}
	err := cs.w.activeBy(cs.ct, cs.now, func(a activeItem) bool {
		r := a.rec
		if !wants(r.rev.Role) || len(wo.at) > 0 && wo.notHeld(idKey(r.id)) {
			return true
		}
		if at := entryOf(r.id, a.i); dups[r.id] {
			if seen[at] {
				return true
			}
			seen[at] = true
		}
		rc := cs.role(r.rev.Role)
		rc.plain++
		if of, ok := r.items[a.i].ofKey(); ok {
			copies = append(copies, waitingFor{waitingCopy{entryOf(r.id, a.i), r.items[a.i].content().hash(), of.index, rc}, of.rec})
			named[of] = entryInfo{}
		}
		return true
	})
	return copies, err
}

func (cs *capState) readOriginals(src source, named map[entryKey]entryInfo) error {
	if len(named) == 0 {
		return nil
	}
	ids := make(map[[32]byte]bool, len(named))
	for k := range named {
		ids[k.rec] = true
	}
	return src.scan(func(id string) bool { return ids[idKey(id)] }, func(r *Record) bool {
		for j := range r.items {
			if k := entryOf(r.id, j); named[k].role == "" {
				if _, wanted := named[k]; wanted {
					named[k] = cs.infoOf(r, j)
				}
			}
		}
		return true
	})
}

func (cs *capState) settle(copies []waitingFor, wants func(role string) bool) error {
	for _, c := range copies {
		of := entryKey{c.rec, c.of}
		copied, err := cs.resolves(c.rc.name, c.hash, of)
		if err != nil {
			return err
		}
		if copied {
			c.rc.plain--
			c.rc.setShared(of, c.rc.shared[of]+1, nil)
		} else {
			cs.putPending(c.rec, append(cs.pending[c.rec], c.waitingCopy))
		}
	}
	for name, rc := range cs.roles {
		if !wants(name) {
			continue
		}
		for k := range rc.shared {
			own, err := cs.occupied(k)
			if err != nil {
				return err
			}
			if own {
				rc.plain--
				rc.shared[k]++
			}
		}
	}
	return nil
}

type txn struct {
	rc      *roleCount
	plain   int
	shared  map[entryKey]int
	pending map[[32]byte][]waitingCopy
}

func (c *roleCount) setShared(k entryKey, n int, t *txn) {
	if t != nil {
		if t.shared == nil {
			t.shared = map[entryKey]int{}
		}
		if _, ok := t.shared[k]; !ok {
			t.shared[k] = c.shared[k]
		}
	}
	c.putShared(k, n)
}

func (c *roleCount) putShared(k entryKey, n int) {
	switch {
	case n <= 0:
		delete(c.shared, k)
	case c.shared == nil:
		c.shared = map[entryKey]int{k: n}
	default:
		c.shared[k] = n
	}
}

func (cs *capState) setPending(rec [32]byte, list []waitingCopy, t *txn) {
	if t != nil {
		if t.pending == nil {
			t.pending = map[[32]byte][]waitingCopy{}
		}
		if _, ok := t.pending[rec]; !ok {
			t.pending[rec] = cs.pending[rec]
		}
	}
	cs.putPending(rec, list)
}

func (cs *capState) putPending(rec [32]byte, list []waitingCopy) {
	cs.pendingN += len(list) - len(cs.pending[rec])
	if len(list) == 0 {
		delete(cs.pending, rec)
	} else {
		cs.pending[rec] = list
	}
}

func (cs *capState) undo(t *txn) {
	t.rc.plain = t.plain
	for k, n := range t.shared {
		t.rc.putShared(k, n)
	}
	for rec, list := range t.pending {
		cs.putPending(rec, list)
	}
}

// try adds the entries in force of r, which is not held, and gives its verdict: [ErrCap] and no trace of r when its role
// would count more entries than its cap, and nil, with r counted, when it fits. The error is a store that cannot be read,
// after which the state is not to be used.
func (cs *capState) try(r *Record) (verdict error, err error) {
	rc := cs.role(r.rev.Role)
	t := &txn{rc: rc, plain: rc.plain}
	if err = cs.arrive(r, rc, t); err != nil {
		return nil, err
	}
	if n := rc.n(); n > rc.limit {
		cs.undo(t)
		return refuse(ErrCap, "%d entries in force for the role %s, over its cap of %d", n, quote([]byte(rc.name)), rc.limit), nil
	}
	return nil, nil
}

func (cs *capState) arrive(r *Record, rc *roleCount, t *txn) error {
	if !cs.retired(r) {
		for j := range r.items {
			if !cs.ct.inForce(r, j, cs.now) {
				continue
			}
			rc.plain++
			of, ok := r.items[j].ofKey()
			if !ok {
				continue
			}
			hash := r.items[j].content().hash()
			copied, err := cs.resolves(rc.name, hash, of)
			switch {
			case err != nil:
				return err
			case copied:
				if err := cs.join(rc, entryOf(r.id, j), of, t); err != nil {
					return err
				}
			default:
				cs.setPending(of.rec, append(cs.pending[of.rec], waitingCopy{entryOf(r.id, j), hash, of.index, rc}), t)
			}
		}
	}
	rec := idKey(r.id)
	list := cs.pending[rec]
	var waiting []waitingCopy
	for _, c := range list {
		copied, err := cs.resolves(c.rc.name, c.hash, entryKey{rec, c.of})
		switch {
		case err != nil:
			return err
		case !copied:
			waiting = append(waiting, c)
		default:
			if err := cs.join(rc, c.at, entryKey{rec, c.of}, t); err != nil {
				return err
			}
		}
	}
	if len(waiting) != len(list) {
		cs.setPending(rec, waiting, t)
	}
	return nil
}

func (cs *capState) join(rc *roleCount, at, of entryKey, t *txn) error {
	if n, shared := rc.shared[at]; shared {
		rc.setShared(at, n-1, t)
	} else {
		rc.plain--
	}
	if n, ok := rc.shared[of]; ok {
		rc.setShared(of, n+1, t)
		return nil
	}
	rc.setShared(of, 1, t)
	own, err := cs.occupied(of)
	if own {
		rc.plain--
		rc.setShared(of, 2, t)
	}
	return err
}
