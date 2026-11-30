package bundle

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
)

// bucket is the owner histogram bucket of k: the number of admin keys that signed it, up to 16. Every record of a role other
// than the owner is in bucket 0.
func bucket(k Kept) int {
	if k.Rev.Role != "owner" {
		return 0
	}
	return min(max(k.Signers, 0), ownerBuckets-1)
}

type roleTally struct {
	records, bytes, entries int
}

// ownerBuckets is the buckets of owner records by the number of admin keys that signed them: 0 to [MaxThreshold], and 1
// more for more.
const ownerBuckets = MaxThreshold + 2

type ownerBucket struct {
	records, bytes, entries, cleanups, cleanupBytes int
}

// Tally is the state of [CheckStored] for 1 server, kept as records enter and leave the set that the coordinator counts. A
// coordinator holds its row for the whole update that reads it, since 2 updates that each read the row and write it back
// lose 1 of the records.
type Tally struct {
	tenant, server string
	roles          map[string]*roleTally
	retired        map[string]*roleTally
	shares         map[share]*roleTally
	owner          [ownerBuckets]ownerBucket
}

type share struct{ role, key string }

// shareOf is the share that k counts in, and false for a record in none: one whose Share is "", and one of a role other
// than the agent's or a delegation's. [share.valid] is the same rule over a row of the binary form.
func shareOf(k Kept) (share, bool) {
	s := share{k.Rev.Role, k.Share}
	return s, s.valid()
}

func (s share) valid() bool { return s.key != "" && SharedRoom(s.role) }

// compareShares orders shares by role and then by key, which is the order of the binary form.
func compareShares(a, b share) int {
	return cmp.Or(strings.Compare(a.role, b.role), strings.Compare(a.key, b.key))
}

func NewTally(tenant, server string) *Tally {
	return &Tally{tenant: tenant, server: server, roles: map[string]*roleTally{}, retired: map[string]*roleTally{}, shares: map[share]*roleTally{}}
}

// RebuildTally is the Tally of the records that held yields for the server of a tenant that are neither spent nor retired.
// A caller whose rooms hold retired records adds those by [Tally.AddRetired] after. An error from held leaves no Tally.
func RebuildTally(tenant, server string, held iter.Seq2[Kept, error]) (*Tally, error) {
	t := NewTally(tenant, server)
	for k, err := range held {
		if err != nil {
			return nil, err
		}
		t.Add(k)
	}
	return t, nil
}

// LoadTally reads the Tally that [Tally.MarshalBinary] wrote for the server of a tenant. A form of another version and
// a Tally of another server are refused as damage.
func LoadTally(b []byte, tenant, server string) (*Tally, error) {
	t := new(Tally)
	switch err := t.UnmarshalBinary(b); {
	case err != nil:
		return nil, err
	case t.tenant != tenant || t.server != server:
		return nil, fmt.Errorf("%w: it is the Tally of server %s of tenant %s", errTally, quote([]byte(t.server)), quote([]byte(t.tenant)))
	}
	return t, nil
}

// Add counts k, a record that entered the set of the server. It does nothing for a record that is not for the tenant and
// server. Each record is added once, and removed once, in any order.
func (t *Tally) Add(k Kept) { t.apply(k, 1, t.roles) }

// Remove undoes [Tally.Add] of k. A Kept other than the one that Add was given makes the Tally wrong: a better copy of a record
// is a Remove of the old copy and an Add of the new one.
func (t *Tally) Remove(k Kept) { t.apply(k, -1, t.roles) }

// AddRetired counts k, an agent or delegated record that a retire ends and that the coordinator's room still holds, in the
// room that [Tally.Check] reads and in no other room or total. A record is in at most 1 of the 2 counts: it leaves by
// [Tally.Remove] before it enters by AddRetired, and by [Tally.RemoveRetired] before it enters by [Tally.Add].
func (t *Tally) AddRetired(k Kept) {
	if SharedRoom(k.Rev.Role) {
		t.apply(k, 1, t.retired)
	}
}

func (t *Tally) RemoveRetired(k Kept) {
	if SharedRoom(k.Rev.Role) {
		t.apply(k, -1, t.retired)
	}
}

func (t *Tally) apply(k Kept, sign int, rooms map[string]*roleTally) {
	if !k.forServer(t.tenant, t.server) {
		return
	}
	role, entries := k.Rev.Role, storedEntries(k.Rev)
	if role == "owner" {
		b := &t.owner[bucket(k)]
		b.records += sign
		b.bytes += sign * k.Bytes
		b.entries += sign * entries
		if cleanup(k) {
			b.cleanups += sign
			b.cleanupBytes += sign * k.Bytes
		}
		return
	}
	count(rooms, role, k, sign)
	if s, ok := shareOf(k); ok {
		count(t.shares, s, k, sign)
	}
}

// count drops a row that holds no record, so that the state is a function of the records held.
func count[K comparable](m map[K]*roleTally, key K, k Kept, sign int) {
	r := m[key]
	if r == nil {
		r = &roleTally{}
		m[key] = r
	}
	r.records += sign
	r.bytes += sign * k.Bytes
	r.entries += sign * storedEntries(k.Rev)
	if r.records <= 0 {
		delete(m, key)
	}
}

func (t *Tally) room(c Kept, adminThreshold int) (records, size, entries int) {
	role := c.Rev.Role
	th := min(max(1, adminThreshold), MaxThreshold)
	quorum := c.meetsQuorum(adminThreshold)
	records, size, entries = 1, c.Bytes, storedEntries(c.Rev)
	if role == "owner" {
		for b, o := range t.owner {
			if (b >= th) == quorum {
				records, size, entries = records+o.records, size+o.bytes, entries+o.entries
			}
		}
	} else if r := t.roles[role]; r != nil {
		records, size, entries = records+r.records, size+r.bytes, entries+r.entries
	}
	return records, size, entries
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
	if !rev.appliesTo(t.tenant, t.server) {
		return refuse(ErrScope, "the record is for %s, not for server %s", quote([]byte(rev.Scope)), quote([]byte(t.server)))
	}
	return nil
}

func (t *Tally) storedRoom(c Kept, adminThreshold int) (records, size, entries int) {
	records, size, entries = t.room(c, adminThreshold)
	if r := t.retired[c.Rev.Role]; r != nil {
		records, size, entries = records+r.records, size+r.bytes, entries+r.entries
	}
	return records, size, entries
}

// checkShare refuses with [ErrCap] an agent or delegated record c whose [Kept.Share] is a key whose share, counted and
// retired records with c, would pass [shareVerdict]'s limits.
func (t *Tally) checkShare(c Kept, times int) error {
	key, ok := shareOf(c)
	if !ok {
		return nil
	}
	size, entries := c.Bytes, storedEntries(c.Rev)
	if s := t.shares[key]; s != nil {
		size, entries = size+s.bytes, entries+s.entries
	}
	return shareVerdict(c.Rev.Role, c.Share, size, entries, times)
}

// Check gives the coordinator's verdict at upload for a record c, in this order: [ErrScope] for a record of another tenant or
// server, [ErrCap] for an agent or delegated record that takes its share past half its room, and [ErrCap] for a record that
// takes its room or the server past the limits of [CheckStored]. The agent and delegated rooms hold their retired records
// ([Tally.AddRetired]) and the totals do not. adminThreshold decides which owner records meet it.
func (t *Tally) Check(c Kept, adminThreshold, times int) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	if err := t.checkShare(c, times); err != nil {
		return err
	}
	records, size, entries := t.storedRoom(c, adminThreshold)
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
// the total, and reads neither the retired records nor the shares.
func (t *Tally) CheckSafetyNet(c Kept, adminThreshold int) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	records, size, entries := t.room(c, adminThreshold)
	if err := safetyNetRoomVerdict(c.Rev.Role, c.meetsQuorum(adminThreshold), records, size, entries); err != nil {
		return err
	}
	if t.pastTotal(c, adminThreshold, false, MaxHostRecords, MaxHostBytes) {
		return hostTotalError(c.Rev.Role)
	}
	return nil
}

var errTally = errors.New("bundle: not a tally")

// tallyVersion is the first byte of a Tally's binary form. [Tally.UnmarshalBinary] refuses every other version.
const tallyVersion = 3

// MarshalBinary is the canonical form of the Tally, so that the same set of records, whatever the order they were added
// and removed in, gives the same bytes. A count below 0, which a record removed and never added leaves, is an error.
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
		if b != (ownerBucket{}) {
			used++
		}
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
	counts := func(r *roleTally) {
		num(r.records)
		num(r.bytes)
		num(r.entries)
	}
	for _, rooms := range []map[string]*roleTally{t.roles, t.retired} {
		num(len(rooms))
		for _, role := range slices.Sorted(maps.Keys(rooms)) {
			str(role)
			counts(rooms[role])
		}
	}
	num(len(t.shares))
	for _, s := range slices.SortedFunc(maps.Keys(t.shares), compareShares) {
		str(s.role)
		str(s.key)
		counts(t.shares[s])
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

// readRows refuses a name that valid refuses, a name read twice, and a row with no record, since no sequence of the
// Tally's calls writes them.
func readRows[K comparable](r *tallyReader, m map[K]*roleTally, key func() K, valid func(K) bool) {
	for range r.number() {
		name := key()
		row := &roleTally{records: r.number(), bytes: r.number(), entries: r.number()}
		if !valid(name) || m[name] != nil || row.records == 0 {
			r.fail("row %s", quote(fmt.Append(nil, name)))
		}
		m[name] = row
		if r.err != nil {
			return
		}
	}
}

// UnmarshalBinary reads what [Tally.MarshalBinary] wrote and refuses anything else, including a form that is not canonical
// and a state that no sequence of [Tally.Add], [Tally.Remove], [Tally.AddRetired] and [Tally.RemoveRetired] reaches. A
// form of any other version is refused before anything else is read. The receiver is unchanged when it fails.
func (t *Tally) UnmarshalBinary(b []byte) error {
	if len(b) > 0 && b[0] != tallyVersion {
		return fmt.Errorf("%w: version %d", errTally, b[0])
	}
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
	readRows(r, got.roles, r.str, func(role string) bool { return role != "owner" })
	readRows(r, got.retired, r.str, SharedRoom)
	readRows(r, got.shares, func() share { return share{role: r.str(), key: r.str()} }, share.valid)
	if r.err != nil {
		return r.err
	}
	if again, err := got.MarshalBinary(); err != nil || !bytes.Equal(again, b) {
		return fmt.Errorf("%w: not the canonical form", errTally)
	}
	*t = *got
	return nil
}
