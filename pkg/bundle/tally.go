package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"slices"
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

// Tally is the state of [CheckStored] for 1 server, kept as records enter and leave the set that the coordinator counts.
// A coordinator holds its row for the whole update that reads it, since 2 updates that each read the row and write it
// back lose 1 of the records.
type Tally struct {
	tenant, server string
	roles          map[string]*roleTally
	owner          [ownerBuckets]ownerBucket
}

func NewTally(tenant, server string) *Tally {
	return &Tally{tenant: tenant, server: server, roles: map[string]*roleTally{}}
}

// RebuildTally is the Tally of the records that held yields for the server of a tenant that are neither spent nor retired.
// An error from held leaves no Tally.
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

// LoadTally reads the Tally that [Tally.MarshalBinary] wrote for the server of a tenant. A Tally of another version is
// rebuilt from held by [RebuildTally], and a damaged form or a Tally of another server is refused.
func LoadTally(b []byte, tenant, server string, held iter.Seq2[Kept, error]) (*Tally, error) {
	t := new(Tally)
	switch err := t.UnmarshalBinary(b); {
	case errors.Is(err, errTallyVersion):
		return RebuildTally(tenant, server, held)
	case err != nil:
		return nil, err
	case t.tenant != tenant || t.server != server:
		return nil, fmt.Errorf("%w: it is the Tally of server %s of tenant %s", errTally, quote([]byte(t.server)), quote([]byte(t.tenant)))
	}
	return t, nil
}

// Add counts k, a record that entered the set of the server. It does nothing for a record that is not for the tenant and
// server. Each record is added once, and removed once, in any order.
func (t *Tally) Add(k Kept) { t.apply(k, 1) }

// Remove undoes [Tally.Add] of k. A Kept other than the one that Add was given makes the Tally wrong: a better copy of a
// record is a Remove of the old copy and an Add of the new one.
func (t *Tally) Remove(k Kept) { t.apply(k, -1) }

func (t *Tally) apply(k Kept, sign int) {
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
	r := t.roles[role]
	if r == nil {
		r = &roleTally{}
		t.roles[role] = r
	}
	r.records += sign
	r.bytes += sign * k.Bytes
	r.entries += sign * entries
	if r.records <= 0 {
		delete(t.roles, role)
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
	if rev.Tenant != t.tenant || (rev.Scope != scopeTenant && rev.Scope != scopeServerPrefix+t.server) {
		return refuse(ErrScope, "the record is for %s, not for server %s", quote([]byte(rev.Scope)), quote([]byte(t.server)))
	}
	return nil
}

// Check gives the verdict of [CheckStored] over the records that the Tally holds, for a record c: [ErrScope] for a record
// of another tenant or server, and [ErrCap] for a record that takes its room or the server past its caps. adminThreshold
// decides which owner records meet it, since the Tally keeps no threshold of its own.
func (t *Tally) Check(c Kept, adminThreshold, times int) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	records, size, entries := t.room(c, adminThreshold)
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
// the total.
func (t *Tally) CheckSafetyNet(c Kept, adminThreshold int) error {
	if err := t.checkScope(c); err != nil {
		return err
	}
	records, size, entries := t.room(c, adminThreshold)
	if err := safetyNetRoomVerdict(c.Rev.Role, records, size, entries); err != nil {
		return err
	}
	if t.pastTotal(c, adminThreshold, false, hostRecords, hostBytes) {
		return hostTotalError()
	}
	return nil
}

var errTally = errors.New("bundle: not a tally")

// errTallyVersion refuses a Tally whose binary form has another version byte, from 1 up, and [LoadTally] answers it by
// rebuilding the Tally. Version 0 is damage and is refused with errTally alone.
var errTallyVersion = fmt.Errorf("%w: another version", errTally)

const tallyVersion = 2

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

// UnmarshalBinary reads what [Tally.MarshalBinary] wrote and refuses anything else, including a form that is not canonical
// and a state that no sequence of [Tally.Add] and [Tally.Remove] reaches. A form of another version from 1 up is refused
// with [errTallyVersion] before anything else is read, and version 0 with errTally alone. The receiver is unchanged when it
// fails.
func (t *Tally) UnmarshalBinary(b []byte) error {
	switch {
	case len(b) > 0 && b[0] == 0:
		return fmt.Errorf("%w: version 0", errTally)
	case len(b) > 0 && b[0] != tallyVersion:
		return fmt.Errorf("%w (%d)", errTallyVersion, b[0])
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
	for range r.number() {
		role := r.str()
		rt := &roleTally{records: r.number(), bytes: r.number(), entries: r.number()}
		if role == "owner" || got.roles[role] != nil || rt.records == 0 {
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
	if again, err := got.MarshalBinary(); err != nil || !bytes.Equal(again, b) {
		return fmt.Errorf("%w: not the canonical form", errTally)
	}
	*t = *got
	return nil
}
