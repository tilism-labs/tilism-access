package bundle

import (
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// droppedSet is the wire forms of the dropped keys, by the role whose records each signs. It is the 1 reading of "a
// dropped key of its role signed it".
type droppedSet map[string]map[string]bool

// newDroppedSet is the set of keys. A nil key is left out, so that it never matches a nil signer.
func newDroppedSet(keys []DroppedKey) droppedSet {
	d := droppedSet{}
	for _, k := range keys {
		if k.Key == nil {
			continue
		}
		if d[k.Role] == nil {
			d[k.Role] = map[string]bool{}
		}
		d[k.Role][blob(k.Key)] = true
	}
	return d
}

// signed reports whether a dropped key of role is among signers. A key dropped from another role does not count, so a
// delegate key of 1 delegation lists no record of another.
func (d droppedSet) signed(role string, signers []ssh.PublicKey) bool {
	blobs := d[role]
	return slices.ContainsFunc(signers, func(k ssh.PublicKey) bool { return blobs[blob(k)] })
}

// DroppedKeys tests whether a dropped key of its role signed a record. A key dropped from another role does not count,
// so a delegate key of 1 delegation signs no record of another, and a nil key signs nothing.
type DroppedKeys struct{ set droppedSet }

func NewDroppedKeys(keys []DroppedKey) DroppedKeys { return DroppedKeys{set: newDroppedSet(keys)} }

// Signed reports whether a dropped key of role is among signers, which are the keys whose signatures verified over a
// record's bytes in its namespace.
func (d DroppedKeys) Signed(role string, signers []ssh.PublicKey) bool {
	return d.set.signed(role, signers)
}

type ListedRecord struct {
	ID  string
	Rev Revocation
	// Bytes is the length of the record's canonical bytes, which [RetireTarget] takes.
	Bytes int
	// Cosigned is that a key of the record's role in next also signed it, so that a retire of it would end an honest
	// revocation. The review offers no retire for it.
	Cosigned bool
}

// SkippedRecord is 1 record that [ListDroppedRecords] could not judge and left out. Only a broken or hostile
// coordinator serves one, so the owner's tool shows the owner each.
type SkippedRecord struct {
	// ID is the ID as recs gave it, which is unchecked for a record that does not load, so a caller clips it to show it.
	ID string
	// Err is why: an error that wraps [ErrUnloadable] for a record that does not load or does not hash to its ID, the
	// decoder's for one that does not parse, [ErrScope] for one of another tenant than next's, and [ErrDuplicateID] for
	// one whose ID the listing has already listed.
	Err error
}

// ListDroppedRecords calls fn with each unspent record of recs that a dropped key of its role signed, marking
// [ListedRecord.Cosigned] one that a key of its role in next also signed. The caller MUST verify each record again and give
// as its Signers the keys that verified over its bytes, since stored Signers miss later co-signers. A record it can't judge
// goes to skip, and an error of recs stops the pass.
func ListDroppedRecords(next Grants, dropped []DroppedKey, recs iter.Seq2[Stored, error], clock time.Time, fn func(ListedRecord) bool, skip func(SkippedRecord)) error {
	if err := checkRetireDrops(dropped); err != nil {
		return err
	}
	switch {
	case clock.IsZero():
		return refuse(ErrInvalid, "the listing needs the device's clock")
	case skip == nil:
		return refuse(ErrInvalid, "the listing needs a skip callback, so that no record is left out unseen")
	}
	l := dropListing{next: next, drops: newDroppedSet(dropped), nextKeys: newRoleKeyCounter(newScope(next)), clock: clock, listed: map[string]bool{}}
	for st, err := range recs {
		if err != nil {
			return err
		}
		if role, ok := namespaceRoles[st.Namespace]; !ok || role != "" && !l.drops.signed(role, st.Signers) {
			continue
		}
		rec, listed, err := l.judge(st)
		switch {
		case err != nil:
			skip(SkippedRecord{ID: st.ID, Err: err})
		case listed && !fn(rec):
			return nil
		}
	}
	return nil
}

type dropListing struct {
	next     Grants
	drops    droppedSet
	nextKeys *roleKeyCounter
	clock    time.Time
	listed   map[string]bool
}

// judge loads the record st and reports whether the listing lists it. The error is why it can't be
// judged, as [SkippedRecord] says.
func (l *dropListing) judge(st Stored) (ListedRecord, bool, error) {
	if l.listed[st.ID] {
		return ListedRecord{}, false, refuse(ErrDuplicateID, "record %s is served again after it was listed", quote([]byte(st.ID)))
	}
	raw, rev, err := loadRecord(st)
	switch {
	case err != nil:
		return ListedRecord{}, false, fmt.Errorf("record %s: %w", quote([]byte(st.ID)), err)
	case rev.Tenant != l.next.Tenant:
		return ListedRecord{}, false, refuse(ErrScope, "record %s is for tenant %s, not for tenant %s", quote([]byte(st.ID)), quote([]byte(rev.Tenant)), quote([]byte(l.next.Tenant)))
	case !l.drops.signed(rev.Role, st.Signers) || Spent(rev, l.clock):
		return ListedRecord{}, false, nil
	}
	l.listed[st.ID] = true
	return ListedRecord{ID: st.ID, Rev: rev, Bytes: len(raw), Cosigned: l.nextKeys.count(rev.Role, st.Signers) > 0}, true, nil
}

// namespaceRoles is the role whose records each record namespace holds. The delegated namespace holds every delegation's
// records, so its role is "" and the record's own role is read from its bytes.
var namespaceRoles = map[string]string{
	NamespaceRevokeOwner: "owner", NamespaceRevokeNarrowing: "narrowing", NamespaceRevokeAgent: "agent", NamespaceRevokeDelegated: "",
}

// checkRetireDrops refuses dropped keys that the review after a drop does not take: none at all, a nil key, or a key of
// a role that signs no records.
func checkRetireDrops(dropped []DroppedKey) error {
	if len(dropped) == 0 {
		return refuse(ErrInvalid, "no dropped key to list the records of")
	}
	for i, d := range dropped {
		switch {
		case d.Key == nil:
			return refuse(ErrKey, "dropped key %d is nil", i)
		case !retiredAfterDrop(d.Role):
			return refuse(ErrInvalid, "dropped key %d is of role %s, which signs no records", i, quote([]byte(d.Role)))
		}
	}
	return nil
}

// retiredAfterDrop reports whether role is one whose records the review after a drop shows: "owner", "narrowing",
// "agent", or "delegated:<id>" with a delegation ID.
func retiredAfterDrop(role string) bool {
	id, delegated := strings.CutPrefix(role, delegatedPrefix)
	return role == "owner" || role == "narrowing" || role == "agent" || delegated && validDelegationID(id)
}
