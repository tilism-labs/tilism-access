package bundle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// Stored is 1 record as a store keeps it: the exact bytes that were signed, and the keys whose signatures verified when
// the copy was kept.
type Stored struct {
	// ID is [RecordID] of the bytes. A walk checks it, so a store that returns other bytes fails closed.
	ID string
	// Namespace is the one the signatures were verified in, which selects the role and the object type.
	Namespace string
	// Signers are the distinct keys that signed the copy, of which a walk counts only the role's keys by the document it
	// is given. A walk keeps no reference to the slice, so a store may reuse 1 buffer for every record.
	Signers []ssh.PublicKey
	// Refused is the host's verdict that it refused a record of a role other than the owner. Render leaves such a record
	// out, and the digest ignores the field, so the coordinator, which leaves it false, computes the same.
	Refused bool
	// Load returns the bytes. It is called only for a record that a pass needs, and the walk keeps nothing of them, so a
	// store that reads from disk holds 1 record at a time.
	Load func() ([]byte, error)
}

// newStoredSource reads the records that the host kept as the strict walk of [RevokeFrom] reads them: a record that the
// host refused is left out, and a record that does not load stops the walk. [RevokeAround] and [newAdmitSource] set
// lenient, so that such a record is quarantined instead.
func newStoredSource(s scope, recs iter.Seq2[Stored, error]) *storedSource {
	return &storedSource{s: s, recs: recs, roles: newRoleKeyCounter(s)}
}

// newAdmitSource reads the records that the host kept for the caps that admit a record. A stored record that does not
// load, or does not hash to its ID, is quarantined and left out of the counts, and it does not stop the admission of
// another record.
func newAdmitSource(s scope, recs iter.Seq2[Stored, error]) *storedSource {
	ss := newStoredSource(s, recs)
	ss.lenient = true
	return ss
}

type storedSource struct {
	s      scope
	recs   iter.Seq2[Stored, error]
	digest bool
	// lenient leaves a record that does not load out and lists it, where [RevokeFrom] stops on it.
	lenient bool
	// roleRules leaves out a record of a role other than the owner that [holdToRole] refuses, for a walk that has no
	// host's verdict ([RevokeFromAdmitted]).
	roleRules bool
	// keepOut gives, in the digest, a record that the set leaves out for being spent or for having no signer of its role,
	// with [Record.out] set, so that [DigestWithRetirementsOf] judges it as a target on its bytes.
	keepOut                 bool
	mark                    time.Time
	roles                   *roleKeyCounter
	spent                   [][32]byte
	quarantined, unparsable []string
}

// size is the number of records that the store lists, counted without reading any of them. It is an upper bound, since the
// walk leaves out the records that are not for this server or that the digest does not count.
func (ss *storedSource) size() int {
	if ss.recs == nil {
		return 0
	}
	n := 0
	for _, err := range ss.recs {
		if err == nil {
			n++
		}
	}
	return n
}

func (ss *storedSource) scan(want func(string) bool, fn func(*Record) bool) error {
	if ss.recs == nil {
		return nil
	}
	for st, err := range ss.recs {
		if err != nil {
			return err
		}
		if !want(st.ID) {
			continue
		}
		rec, err := ss.read(st)
		if err != nil {
			return err
		}
		if rec != nil && !fn(rec) {
			return nil
		}
	}
	return nil
}

// read returns the record of st, or nil if the pass does not count it, and an owner record that its signatures do not
// support with refused set. A record that does not load, a refused one included, is quarantined in the digest, in
// admission and in [RevokeAround], and is an error that wraps [ErrUnloadable] in [RevokeFrom].
func (ss *storedSource) read(st Stored) (*Record, error) {
	owner := st.Namespace == NamespaceRevokeOwner
	refused := !ss.digest && st.Refused && !owner
	if refused && !ss.lenient {
		return nil, nil
	}
	raw, err := st.bytes()
	if err != nil {
		// The digest leaves out a record that does not load, so that the proof differs and the coordinator serves it
		// again. A render without the record could widen access, so [RevokeFrom] fails, and [RevokeAround] renders around
		// it with the revoked set of the generation it replaces.
		if ss.digest || ss.lenient {
			ss.quarantined = append(ss.quarantined, st.ID)
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrUnloadable, err)
	}
	if refused {
		return nil, nil
	}
	rev, items, err := readRecord(st.Namespace, raw)
	switch {
	case err != nil:
		if ss.digest {
			ss.unparsable = append(ss.unparsable, st.ID)
		}
		return nil, nil
	case !rev.AppliesTo(ss.s.g):
		return nil, nil
	case ss.roleRules && !owner && !holdsToRole(ss.s, cand{rev: rev, id: st.ID, keys: st.Signers}):
		return nil, nil
	}
	signers := ss.roles.count(rev.Role, st.Signers)
	out := false
	switch {
	case !ss.digest:
	case Spent(rev, ss.mark):
		// Spent comes first, so that a record whose only signer has left the document is still listed, and a host drops it.
		ss.spent = append(ss.spent, idKey(st.ID))
		out = true
	case signers == 0:
		out = true
	}
	if out && !ss.keepOut {
		return nil, nil
	}
	return &Record{id: st.ID, rev: rev, signers: signers, items: items, refused: owner && !ss.s.holds(rev, items, signers), out: out}, nil
}

// holds reports whether an owner record's signatures support every entry by the document. It follows from the record
// and the document alone, so the host and the coordinator agree on it whatever the order that records arrived in.
func (s scope) holds(rev Revocation, items []item, signers int) bool {
	need := 1
	for i := range items {
		n, err := s.check(rev.Role, items[i])
		if err != nil {
			return false
		}
		need = max(need, n)
	}
	return signers >= need
}

// counted is r as the walk of the document of s reads it: its signers are the role's keys of the document among the keys
// that signed it. It is r itself when r holds no keys.
func (s scope) counted(r *Record) *Record { return s.countedBy(r, r.items) }

// countedBy is [scope.counted] with an owner record's support read from items, which are r's entries or 1 entry of each
// class of them ([entryClasses]), since [scope.holds] answers alike for both.
func (s scope) countedBy(r *Record, items []item) *Record {
	if r.keys == nil {
		return r
	}
	cp := *r
	role, _ := s.roleKeys(r.rev.Role)
	cp.signers = countKeys(role, r.keys)
	if cp.rev.Role == "owner" {
		cp.refused = !s.holds(cp.rev, items, cp.signers)
	}
	return &cp
}

// holdsToRole reports whether [holdToRole] admits c, for a walk that has no host's verdict. It drops the record that
// holdToRole builds, which holds c.keys, so a store may still reuse 1 buffer for the signers of every record.
func holdsToRole(s scope, c cand) bool {
	_, err := holdToRole(s, c)
	return err == nil
}

type roleKeyCounter struct {
	s    scope
	sets map[string]map[string]bool
}

func newRoleKeyCounter(s scope) *roleKeyCounter {
	return &roleKeyCounter{s: s, sets: map[string]map[string]bool{}}
}

// count is how many distinct keys of signers are keys of role by the document. It keeps nothing of the slice, since a
// store may reuse 1 buffer for the signers of every record.
func (c *roleKeyCounter) count(role string, signers []ssh.PublicKey) int {
	keys, ok := c.sets[role]
	if !ok {
		keys, _ = c.s.roleKeys(role)
		c.sets[role] = keys
	}
	return countKeys(keys, signers)
}

func countKeys(keys map[string]bool, signers []ssh.PublicKey) int {
	var seen []string
	for _, k := range signers {
		b := blob(k)
		if keys[b] && !slices.Contains(seen, b) {
			seen = append(seen, b)
		}
	}
	return len(seen)
}

// bytes loads the record's bytes and checks them against its ID, the 1 test of whether a stored copy is what it was
// stored as. A copy that fails it, a refused copy included, is quarantined, and [ReadStored] refuses it.
func (st Stored) bytes() ([]byte, error) {
	raw, err := st.Load()
	if err == nil && RecordID(raw) != st.ID {
		err = refuse(ErrIDMismatch, "stored as %s", quote([]byte(st.ID)))
	}
	return raw, err
}

// Unloadable reports whether st is quarantined: it does not load or its bytes do not hash to its ID. It loads the bytes and
// keeps none of them.
func (st Stored) Unloadable() bool {
	_, err := st.bytes()
	return err != nil
}

// RoleSigners is how many of keys are keys of role by g: the admin keys for "owner", the narrowing key, the read keys, or
// the keys of the delegation that "delegated:<id>" names. A role that g lacks has no keys, so the answer is 0.
func RoleSigners(g Grants, role string, keys []ssh.PublicKey) int {
	set, _ := newScope(g).roleKeys(role)
	return countKeys(set, keys)
}

// RoleKeys are the keys of role by g, the keys that [RoleSigners] counts, and a role that g lacks has none. A key line
// that does not parse is left out, and the keys are in ascending order of key blob.
func RoleKeys(g Grants, role string) []ssh.PublicKey {
	set, _ := newScope(g).roleKeys(role)
	return keysOfBlobs(set)
}

// BetterCopy reports whether a copy signed by candidate should replace the held copy, which is when more of its keys
// are the role's by g, so that a 1-signature copy of a quorum record does not shadow the quorum copy. A tie keeps the
// held copy.
func BetterCopy(g Grants, role string, held, candidate []ssh.PublicKey) bool {
	return newScope(g).better(role, held, candidate)
}

func readRecord(namespace string, raw []byte) (Revocation, []item, error) {
	kind, ok := kindOf(namespace)
	if !ok || !isRevocation(kind) {
		return Revocation{}, nil, refuse(ErrUnknownNamespace, "%s is not the namespace of a record", quote([]byte(namespace)))
	}
	rev, _, err := decodeRevocation(kind, raw)
	if err != nil {
		return Revocation{}, nil, err
	}
	items, err := newItems(*rev)
	return *rev, items, err
}

// ReadStored admits a record that the host kept again under g; held are the records admitted so far, without this one,
// and must give the same records each time. A record that does not load or does not hash to its ID wraps
// [ErrUnloadable], so that apply defers it and does not refuse it.
func ReadStored(g Grants, st Stored, held iter.Seq2[Stored, error], now time.Time) (Record, error) {
	out, err := ReadmitStored(g, []Stored{st}, held, now)
	if err != nil {
		return Record{}, err
	}
	return out[0].Record, out[0].Err
}

// ReadmitStored is [ReadStored] for a batch of kept records, which it admits together in record-ID order, each counting
// toward the next. Each [Admission] of the result carries that record's own error, [ErrUnloadable] included; the
// returned error is for a store that cannot be read.
func ReadmitStored(g Grants, sts []Stored, held iter.Seq2[Stored, error], now time.Time) ([]Admission, error) {
	return admitInputs(g, held, len(sts), func(i int) (cand, error) { return storedCandidate(sts[i]) }, nil, now)
}

// storedCandidate wraps [ErrUnloadable] for a copy that does not load or does not hash to its ID. The signers are
// copied, since a store may reuse 1 buffer for the signers of every record.
func storedCandidate(st Stored) (cand, error) {
	_, rev, err := loadRecord(st)
	if err != nil {
		return cand{}, err
	}
	return cand{rev: rev, id: st.ID, keys: slices.Clone(st.Signers)}, nil
}

// KeptOf is the kept copy st as the stored caps count it. A copy that does not load or does not hash to its ID wraps
// [ErrUnloadable], and one whose bytes are not a revocation record of st.Namespace gives the decode error. A caller
// leaves either out of its counts.
func KeptOf(st Stored) (Kept, error) {
	raw, rev, err := loadRecord(st)
	if err != nil {
		return Kept{}, err
	}
	return Kept{ID: st.ID, Rev: rev, Bytes: len(raw), Signers: len(st.Signers)}, nil
}

// InertKeptFor returns the function that gives the [Kept] of a copy kept as inert: 1 record of its bytes with no entries,
// in the room its namespace and signers select. A delegate's copy whose signers belong to no single delegation is counted
// in the delegate role's room with no ID, so it is never left uncounted. The function is not safe to call from 2
// goroutines.
func InertKeptFor(g Grants) func(Stored) (Kept, error) {
	var owners map[string]string
	return func(st Stored) (Kept, error) {
		kind, _ := kindOf(st.Namespace)
		role := roleOf(kind)
		if role == "" {
			return Kept{}, refuse(ErrInvalid, "the namespace %s holds no revocation record", quote([]byte(st.Namespace)))
		}
		raw, err := st.bytes()
		if err != nil {
			return Kept{}, fmt.Errorf("%w: %w", ErrUnloadable, err)
		}
		if kind == KindRevokeDelegated {
			if owners == nil {
				if owners, err = delegateOwners(g); err != nil {
					return Kept{}, err
				}
			}
			id, _, _ := delegationOf(owners, st.Signers)
			role += id
		}
		return Kept{ID: st.ID, Rev: Revocation{Tenant: g.Tenant, Role: role, Scope: scopeTenant}, Bytes: len(raw), Signers: len(st.Signers)}, nil
	}
}

// loadRecord wraps [ErrUnloadable] for a copy that does not load or does not hash to its ID, so that a caller defers it
// and does not refuse it. A copy that does not decode returns the decode error unwrapped.
func loadRecord(st Stored) ([]byte, Revocation, error) {
	raw, err := st.bytes()
	if err != nil {
		return nil, Revocation{}, fmt.Errorf("%w: %w", ErrUnloadable, err)
	}
	rev, _, err := readRecord(st.Namespace, raw)
	return raw, rev, err
}

type Set struct {
	digest         string
	n              int
	retired, spent [][32]byte
	quarantined    []string
	unparsable     []string
}

// Digest is the sync proof's records digest: "sha256:" and the SHA-256 of the IDs of the set sorted as raw 32-byte
// values and concatenated, then its count as an 8-byte big-endian integer. The empty set is the SHA-256 of 8 zero bytes.
func (s Set) Digest() string { return s.digest }

func (s Set) Len() int { return s.n }

func idSeq(ids [][32]byte) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, k := range ids {
			if !yield(idString(k)) {
				return
			}
		}
	}
}

// Retired are the IDs, in order, of the records that a retire in the set removed. The coordinator keeps their bytes,
// since the retire may stop qualifying with a later document.
func (s Set) Retired() iter.Seq[string] { return idSeq(s.retired) }

// Spent are the IDs of the records that left the set because every entry is more than 7 days past its `not_after` by the
// mark. Both sides drop their bytes, as no later mark brings one back.
func (s Set) Spent() iter.Seq[string] { return idSeq(s.spent) }

// Quarantined are the IDs of the stored records that did not load or did not hash to their ID. They are left out of the
// set so that the coordinator serves them again. Until they are back, [RevokeFrom] fails with [ErrUnloadable] and
// [RevokeAround] renders around them with the revoked set of the generation it replaces.
func (s Set) Quarantined() iter.Seq[string] { return slices.Values(s.quarantined) }

// Unparsable are the IDs of the stored records whose bytes hash to their ID and do not parse. The host keeps each as
// inert and shows it with a danger line, and render goes on without it.
func (s Set) Unparsable() iter.Seq[string] { return slices.Values(s.unparsable) }

// DigestOf computes the records digest of the sync proof for the host that runs g with time high-water mark mark. It reads no state or verdict of the
// host, so the coordinator computes the same value, and recs must give the same records each time it is read. A duplicate ID is [ErrDuplicateID], and
// records that do not load or do not parse are listed by [Set.Quarantined] and [Set.Unparsable].
func DigestOf(g Grants, recs iter.Seq2[Stored, error], mark time.Time) (Set, error) {
	set, _, _, err := digestOf(g, recs, mark, false)
	return set, err
}

// DigestWithRetirementsOf is [DigestOf] for the coordinator, which also needs the retires that act and the records that
// hold them. It returns the same [Set] as [DigestOf], 1 [Retirement] for each record a retire of the set ends, in
// ascending order of Target, and the IDs of the records of the set that hold a retire. It fails as [DigestOf] does, and
// also with [ErrInvalid] if the retires that act do not name exactly the records that the walk retired.
func DigestWithRetirementsOf(g Grants, recs iter.Seq2[Stored, error], mark time.Time) (Set, []Retirement, []string, error) {
	return digestOf(g, recs, mark, true)
}

func digestOf(g Grants, recs iter.Seq2[Stored, error], mark time.Time, withRetirements bool) (Set, []Retirement, []string, error) {
	s := newScope(g)
	src := &storedSource{s: s, recs: recs, digest: true, keepOut: withRetirements, mark: mark, roles: newRoleKeyCounter(s)}
	newWalkFor := newWalk
	if withRetirements {
		newWalkFor = newTrackingWalk
	}
	w, err := newWalkFor(src.s, src)
	if err != nil {
		return Set{}, nil, nil, err
	}
	if w.dup {
		return Set{}, nil, nil, refuse(ErrDuplicateID, "a record is held twice")
	}
	out := Set{spent: src.spent, quarantined: src.quarantined, unparsable: src.unparsable}
	h := sha256.New()
	for i := range w.slots {
		switch sl := &w.slots[i]; {
		case sl.flags&fOut != 0:
		case sl.flags&fRetired != 0:
			out.retired = append(out.retired, sl.id)
		default:
			h.Write(sl.id[:])
			out.n++
		}
	}
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(out.n)) //nolint:gosec // a count is not negative
	h.Write(count[:])
	out.digest = "sha256:" + hex.EncodeToString(h.Sum(nil))
	if !withRetirements {
		return out, nil, nil, nil
	}
	rets, err := w.retirements(w.retiredIDs())
	if err != nil {
		return Set{}, nil, nil, err
	}
	return out, rets, w.retireHolders(), nil
}

// RevokeFrom is [Revoke] over a stream of kept records, and is the strict walk: a record that does not load or does not hash to its ID is an error that
// wraps [ErrUnloadable], since rendering without it could widen access. A host renders with [RevokeAround] instead. A signature counts only while its
// signer is one of the role's keys by g now.
func RevokeFrom(g Grants, recs iter.Seq2[Stored, error], now time.Time) (Revoked, error) {
	src := newStoredSource(newScope(g), recs)
	return revoke(src.s, src, now, nil)
}

// RevokeFromAdmitted is [RevokeFrom] for the coordinator, which has no host verdict: it holds each record of a role other
// than the owner to the admission checks that [AdmitFrom] runs, except the cap on entries in force. A record that a host
// refused for its cap therefore revokes here and not on that host, which fails closed.
func RevokeFromAdmitted(g Grants, recs iter.Seq2[Stored, error], now time.Time) (Revoked, error) {
	src := admittedSource(g, recs)
	return revoke(src.s, src, now, nil)
}

// hostSource reads recs by the host's own verdicts ([Stored.Refused]) and not by the role rules of g, and quarantines a
// record that does not load. [RevokeAround] and [ActiveEntriesKept] both read through it, so that the entries a host
// lists are the ones its render takes.
func hostSource(g Grants, recs iter.Seq2[Stored, error]) *storedSource {
	src := newStoredSource(newScope(g), recs)
	src.lenient = true
	return src
}

// admittedSource reads recs as the coordinator's walk does, holding each record of a role other than the owner to the role
// rules of g. [RevokeFromAdmitted] and [ActiveEntriesAdmitted] both read through it, so that they judge the same records.
func admittedSource(g Grants, recs iter.Seq2[Stored, error]) *storedSource {
	src := newStoredSource(newScope(g), recs)
	src.roleRules = true
	return src
}
