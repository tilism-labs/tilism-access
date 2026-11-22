package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"slices"
)

// Lookup answers the free-copy rule for a [Tally] from the coordinator's own tables: what an original says, and which
// records hold a copy of it. The zero Lookup holds nothing, so a Tally that is given it finds no original and no copy.
type Lookup struct {
	byID func(id string) (Kept, bool, error)
	byOf func(role string, of Ref) iter.Seq2[Kept, error]
}

// LookupFrom is the [Lookup] of a store that can give a record by its ID, and the records that have an add entry whose `of`
// names a given entry. byOf yields each such record of the role once, in any order, and either function may be called with
// the record being added or removed, which the Tally ignores.
func LookupFrom(byID func(id string) (Kept, bool, error), byOf func(role string, of Ref) iter.Seq2[Kept, error]) Lookup {
	return Lookup{byID: byID, byOf: byOf}
}

// original is the record that holds the entry that of names, and its content hash, when the entry is an add entry of a
// record of role that carries no `of` of its own, so that a chain of copies is never an original.
func (l Lookup) original(role string, of Ref) (Kept, [32]byte, bool, error) {
	if l.byID == nil {
		return Kept{}, [32]byte{}, false, nil
	}
	k, ok, err := l.byID(of.Record)
	if err != nil || !ok || k.ID != of.Record || k.Rev.Role != role {
		return Kept{}, [32]byte{}, false, err
	}
	for i, t := range k.Rev.Add.All() {
		if uint64(i) == of.Index { //nolint:gosec // an index is not negative
			if t.Of != (Ref{}) {
				return Kept{}, [32]byte{}, false, nil
			}
			return k, targetHash(t), true, nil
		}
	}
	return Kept{}, [32]byte{}, false, nil
}

type span struct {
	lo, hi int
	any    bool
}

func (s span) with(b int) span {
	if !s.any {
		return span{b, b, true}
	}
	return span{min(s.lo, b), max(s.hi, b), true}
}

func (t *Tally) copies(l Lookup, role string, of Ref, hash [32]byte, skip string) (span, error) {
	var out span
	if l.byOf == nil {
		return out, nil
	}
	for k, err := range l.byOf(role, of) {
		if err != nil {
			return span{}, err
		}
		if k.ID == skip || k.Rev.Role != role || !k.forServer(t.tenant, t.server) {
			continue
		}
		for _, e := range k.Rev.Add.All() {
			if e.Of == of && targetHash(e) == hash {
				out = out.with(bucket(k))
				break
			}
		}
	}
	return out, nil
}

// bucket is the owner histogram bucket of k: the number of admin keys that signed it, up to 16. Every record of a role other
// than the owner is in bucket 0.
func bucket(k Kept) int {
	if k.Rev.Role != "owner" {
		return 0
	}
	return min(max(k.Signers, 0), ownerBuckets-1)
}

func freeAt(bo int, sp span, t int) bool {
	switch {
	case !sp.any:
		return false
	case bo >= t:
		return sp.hi >= t
	}
	return sp.lo < t
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

type roleTally struct {
	records, bytes, entries, free int
}

// ownerBuckets is the buckets of owner records by the number of admin keys that signed them: 0 to [MaxThreshold], and 1
// more for more.
const ownerBuckets = MaxThreshold + 2

type ownerBucket struct {
	records, bytes, entries, cleanups, cleanupBytes int
}

// Tally is the state of [CheckStored] for 1 server, kept as records enter and leave the set that the coordinator counts. A
// coordinator holds its row for the whole update that reads it, since 2 updates that each read the row and write it back lose
// 1 of the records.
type Tally struct {
	tenant, server string
	roles          map[string]*roleTally
	owner          [ownerBuckets]ownerBucket
	ownerFree      [MaxThreshold + 1][2]int
}

func NewTally(tenant, server string) *Tally {
	return &Tally{tenant: tenant, server: server, roles: map[string]*roleTally{}}
}

type copyNaming struct {
	of   Ref
	hash [32]byte
	bo   int
}

func (t *Tally) naming(l Lookup, k Kept) ([]copyNaming, error) {
	var refs []Ref
	says := map[Ref][][32]byte{}
	for _, e := range k.Rev.Add.All() {
		if e.Of == (Ref{}) {
			continue
		}
		if _, seen := says[e.Of]; !seen {
			refs = append(refs, e.Of)
		}
		says[e.Of] = append(says[e.Of], targetHash(e))
	}
	var out []copyNaming
	for _, of := range refs {
		orig, hash, ok, err := l.original(k.Rev.Role, of)
		if err != nil {
			return nil, err
		}
		if ok && orig.forServer(t.tenant, t.server) && slices.Contains(says[of], hash) {
			out = append(out, copyNaming{of, hash, bucket(orig)})
		}
	}
	return out, nil
}

func (t *Tally) addFree(role string, bo int, sp span, sign int) {
	if !sp.any {
		return
	}
	if role != "owner" {
		if r := t.roles[role]; r != nil {
			r.free += sign
		}
		return
	}
	for th := 1; th <= MaxThreshold; th++ {
		if freeAt(bo, sp, th) {
			t.ownerFree[th][b2i(bo >= th)] += sign
		}
	}
}

// Add counts k, a record that entered the set of the server, and does nothing for a record that is not for the tenant
// and server. Each record is added once, and removed once, in any order, and an error from l leaves the Tally as it was.
func (t *Tally) Add(k Kept, l Lookup) error { return t.apply(k, l, 1) }

// Remove undoes [Tally.Add] of k. A Kept other than the one that Add was given makes the Tally wrong: a better copy of a
// record is a Remove of the old copy and an Add of the new one. An error is from l, and leaves the Tally as it was.
func (t *Tally) Remove(k Kept, l Lookup) error { return t.apply(k, l, -1) }

// apply reads everything l says before the Tally changes.
func (t *Tally) apply(k Kept, l Lookup, sign int) error {
	if !k.forServer(t.tenant, t.server) {
		return nil
	}
	role, bk := k.Rev.Role, bucket(k)
	named, err := t.naming(l, k)
	if err != nil {
		return err
	}
	type freed struct {
		bo int
		sp span
	}
	shifts := make([]freed, len(named))
	for i, n := range named {
		if shifts[i].sp, err = t.copies(l, role, n.of, n.hash, k.ID); err != nil {
			return err
		}
		shifts[i].bo = n.bo
	}
	var own []freed
	for i, e := range k.Rev.Add.All() {
		if e.Of != (Ref{}) {
			continue
		}
		sp, err := t.copies(l, role, Ref{k.ID, uint64(i)}, targetHash(e), "") //nolint:gosec // an index is not negative
		if err != nil {
			return err
		}
		if sp.any {
			own = append(own, freed{bk, sp})
		}
	}
	entries := k.Rev.Add.Len() + k.Rev.Clear.Len()
	if role == "owner" {
		b := &t.owner[bk]
		b.records += sign
		b.bytes += sign * k.Bytes
		b.entries += sign * entries
		if cleanup(k) {
			b.cleanups += sign
			b.cleanupBytes += sign * k.Bytes
		}
	} else {
		r := t.roles[role]
		if r == nil {
			r = &roleTally{}
			t.roles[role] = r
		}
		r.records += sign
		r.bytes += sign * k.Bytes
		r.entries += sign * entries
	}
	for _, s := range shifts {
		t.addFree(role, s.bo, s.sp, -sign)
		t.addFree(role, s.bo, s.sp.with(bk), sign)
	}
	for _, s := range own {
		t.addFree(role, s.bo, s.sp, sign)
	}
	if r := t.roles[role]; r != nil && r.records <= 0 {
		delete(t.roles, role)
	}
	return nil
}

func (t *Tally) room(c Kept, adminThreshold int, l Lookup) (records, size, entries int, err error) {
	role := c.Rev.Role
	th := min(max(1, adminThreshold), MaxThreshold)
	quorum := c.meetsQuorum(adminThreshold)
	records, size, entries = 1, c.Bytes, c.Rev.Add.Len()+c.Rev.Clear.Len()
	free := 0
	if role == "owner" {
		for b, o := range t.owner {
			if (b >= th) == quorum {
				records, size, entries = records+o.records, size+o.bytes, entries+o.entries
			}
		}
		free = t.ownerFree[th][b2i(quorum)]
	} else if r := t.roles[role]; r != nil {
		records, size, entries, free = records+r.records, size+r.bytes, entries+r.entries, r.free
	}
	named, err := t.naming(l, c)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, n := range named {
		if role == "owner" && (n.bo >= th) != quorum {
			continue
		}
		sp, err := t.copies(l, role, n.of, n.hash, c.ID)
		if err != nil {
			return 0, 0, 0, err
		}
		if !freeAt(n.bo, sp, th) {
			free++
		}
	}
	return records, size, entries - free, nil
}

func (t *Tally) totals(c Kept, adminThreshold int, cleanups bool) (records, size int) {
	if !exemptFromTotal(c, adminThreshold, cleanups) {
		records, size = 1, c.Bytes
	}
	for role, r := range t.roles {
		if !exemptFromTotal(Kept{Rev: Revocation{Role: role}}, adminThreshold, cleanups) {
			records += r.records
			size += r.bytes
		}
	}
	owner := Kept{Rev: Revocation{Role: "owner", Add: NewList(Target{})}}
	for b, o := range t.owner {
		owner.Signers = b
		if !exemptFromTotal(owner, adminThreshold, cleanups) {
			records += o.records
			size += o.bytes
			if cleanups {
				records -= o.cleanups
				size -= o.cleanupBytes
			}
		}
	}
	return records, size
}

// pastTotal reports whether the records of the Tally and c hold more than records or bytes. A record that is
// [exemptFromTotal] is never past a total.
func (t *Tally) pastTotal(c Kept, adminThreshold int, cleanups bool, records, bytes int) bool {
	if exemptFromTotal(c, adminThreshold, cleanups) {
		return false
	}
	n, size := t.totals(c, adminThreshold, cleanups)
	return overTotal(n, size, records, bytes)
}

// checkScope refuses with [ErrScope] a record c that is for another tenant, or for the scope of another server.
func (t *Tally) checkScope(c Kept) error {
	rev := c.Rev
	if rev.Tenant != t.tenant || (rev.Scope != scopeTenant && rev.Scope != scopeServerPrefix+t.server) {
		return refuse(ErrScope, "the record is for %s, not for server %s", quote([]byte(rev.Scope)), quote([]byte(t.server)))
	}
	return nil
}

// Check gives the verdict of [CheckStored] over the records that the Tally holds, for a record c: [ErrScope] for a record
// of another tenant or server, and [ErrCap] for a record that takes its room or the server past its caps. An error from l
// is returned as it is. adminThreshold decides which owner records meet it, since the Tally keeps no threshold of its own.
func (t *Tally) Check(c Kept, adminThreshold, times int, l Lookup) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	records, size, entries, err := t.room(c, adminThreshold, l)
	if err != nil {
		return err
	}
	if err := storedRoomVerdict(c.Rev.Role, records, size, entries, times); err != nil {
		return err
	}
	if t.pastTotal(c, adminThreshold, true, serverRecords, serverBytes) {
		return serverTotalError()
	}
	return nil
}

// CheckSafetyNet gives the verdict of [CheckSafetyNet] over the records that the Tally holds, in the same order and with
// the same errors, for a record that a host posts. Unlike [Tally.Check] it counts the owner records with no add entry in
// the total. An error from l is returned as it is.
func (t *Tally) CheckSafetyNet(c Kept, adminThreshold int, l Lookup) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	records, size, entries, err := t.room(c, adminThreshold, l)
	if err != nil {
		return err
	}
	if err := safetyNetRoomVerdict(c.Rev.Role, records, size, entries); err != nil {
		return err
	}
	if t.pastTotal(c, adminThreshold, false, hostRecords, hostBytes) {
		return hostTotalError()
	}
	return nil
}

var errTally = errors.New("bundle: not a tally")

const tallyVersion = 1

// MarshalBinary is the canonical form of the Tally, so that the same set of records, whatever the order they were added and
// removed in, gives the same bytes. A count below 0, which a record removed and never added leaves, is an error.
func (t *Tally) MarshalBinary() ([]byte, error) {
	out := []byte{tallyVersion}
	str := func(s string) {
		out = binary.AppendUvarint(out, uint64(len(s)))
		out = append(out, s...)
	}
	negative := false
	num := func(n int) {
		negative = negative || n < 0
		out = binary.AppendUvarint(out, uint64(max(n, 0)))
	}
	str(t.tenant)
	str(t.server)
	used := 0
	for _, b := range t.owner {
		used += b2i(b != ownerBucket{})
	}
	num(used)
	for i, b := range t.owner {
		if b != (ownerBucket{}) {
			out = append(out, byte(i))
			num(b.records)
			num(b.bytes)
			num(b.entries)
			num(b.cleanups)
			num(b.cleanupBytes)
		}
	}
	cells := 0
	for _, row := range t.ownerFree {
		cells += b2i(row[0] != 0) + b2i(row[1] != 0)
	}
	num(cells)
	for th, row := range t.ownerFree {
		for room, n := range row {
			if n != 0 {
				out = append(out, byte(th), byte(room))
				num(n)
			}
		}
	}
	roles := make([]string, 0, len(t.roles))
	for role := range t.roles {
		roles = append(roles, role)
	}
	slices.Sort(roles)
	num(len(roles))
	for _, role := range roles {
		r, ok := t.roles[role]
		if !ok {
			continue
		}
		str(role)
		num(r.records)
		num(r.bytes)
		num(r.entries)
		num(r.free)
	}
	if negative {
		return nil, fmt.Errorf("%w: a count below 0, from a record that was removed and not added", errTally)
	}
	return out, nil
}

type tallyReader struct {
	b   []byte
	err error
}

func (r *tallyReader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s", errTally, fmt.Sprintf(format, args...))
	}
}

func (r *tallyReader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.fail("short")
		return []byte{}
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *tallyReader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail("bad varint")
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *tallyReader) number() int {
	v := r.uvarint()
	if v > 1<<40 {
		r.fail("number %d", v)
		return 0
	}
	return int(v)
}

// str reads a string whose length the input must hold, so that a count of 2^40 allocates nothing.
func (r *tallyReader) str() string { return string(r.take(r.number())) }

func (r *tallyReader) byteIn(limit int, what string) int {
	b := r.take(1)
	if r.err != nil {
		return 0
	}
	if int(b[0]) >= limit {
		r.fail("%s %d", what, b[0])
		return 0
	}
	return int(b[0])
}

// UnmarshalBinary reads what [Tally.MarshalBinary] wrote and refuses anything else, including a form that is not
// canonical and a state that no sequence of [Tally.Add] and [Tally.Remove] reaches. The receiver is unchanged when it
// fails.
func (t *Tally) UnmarshalBinary(b []byte) error {
	r := &tallyReader{b: b}
	r.take(1)
	got := NewTally(r.str(), r.str())
	for range r.number() {
		i := r.byteIn(ownerBuckets, "owner bucket")
		got.owner[i] = ownerBucket{r.number(), r.number(), r.number(), r.number(), r.number()}
		if o := got.owner[i]; o.cleanups > o.records || o.cleanupBytes > o.bytes {
			r.fail("owner bucket %d holds %d records and %d cleanups", i, o.records, o.cleanups)
		}
		if r.err != nil {
			break
		}
	}
	ownerEntries := 0
	for _, o := range got.owner {
		ownerEntries += o.entries
	}
	for range r.number() {
		th, room := r.byteIn(MaxThreshold+1, "threshold"), r.byteIn(2, "room")
		if th == 0 {
			r.fail("threshold 0")
		}
		got.ownerFree[th][room] = r.number()
		if r.err != nil {
			break
		}
	}
	for range r.number() {
		role := r.str()
		rt := &roleTally{records: r.number(), bytes: r.number(), entries: r.number(), free: r.number()}
		if role == "owner" || got.roles[role] != nil || rt.records == 0 || rt.free > rt.entries {
			r.fail("role %s", quote([]byte(role)))
		}
		got.roles[role] = rt
		if r.err != nil {
			break
		}
	}
	if r.err != nil {
		return r.err
	}
	for th, row := range got.ownerFree {
		if row[0]+row[1] > ownerEntries {
			return fmt.Errorf("%w: %d free owner originals at threshold %d, for %d entries", errTally, row[0]+row[1], th, ownerEntries)
		}
	}
	if again, err := got.MarshalBinary(); err != nil || !bytes.Equal(again, b) {
		return fmt.Errorf("%w: not the canonical form", errTally)
	}
	*t = *got
	return nil
}
