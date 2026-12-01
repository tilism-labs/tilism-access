package policydoc

import (
	"iter"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// DroppedSigningKeys are the keys that head lists in admin_keys, read_keys or narrowing_key and that next does not list in
// the same field in the same encoding, with the roles "owner", "agent" and "narrowing", in that order. The comparison is by
// exact wire encoding, because a verifier trusts a key by its encoding, so a key that next rewrites as its FIDO twin is
// dropped.
func DroppedSigningKeys(head, next Doc) []bundle.DroppedKey {
	out := droppedFrom("owner", adminLines(head), adminLines(next))
	out = append(out, droppedFrom("agent", readLines(head), readLines(next))...)
	return append(out, droppedFrom("narrowing", narrowingLines(head), narrowingLines(next))...)
}

// DroppedDelegateKeys are the keys of head's delegations that the delegation of that ID in next does not list in the same
// encoding, each with the role "delegated:<id>". The comparison is [DroppedSigningKeys]'s, so a key rewritten as its FIDO
// twin is dropped, and [bundle.PlanCarry] refuses a change that drops one with [bundle.ErrInvalid].
func DroppedDelegateKeys(head, next Doc) []bundle.DroppedKey {
	var out []bundle.DroppedKey
	for e := range head.Delegations.All() {
		kept, _ := next.Delegations.Get(e.Name)
		out = append(out, droppedFrom(bundle.DelegatedRole(e.Name), delegateLines(e.Value), delegateLines(kept))...)
	}
	return out
}

func delegateLines(d Delegation) []string {
	lines := make([]string, 0, d.Keys.Len())
	for _, k := range d.Keys.All() {
		lines = append(lines, k)
	}
	return lines
}

// ListDroppedRecords is [bundle.ListDroppedRecords] under next's keys, by the projection that [CheckPolicyRecord] judges
// with. The caller MUST verify each record of recs again under next's keys of its role and the keys of dropped and give
// those as its Signers, because the coordinator's stored Signers lack a key that joined the role later, so listing by
// them retires a record that next's keys also signed.
func ListDroppedRecords(next Doc, dropped []bundle.DroppedKey, recs iter.Seq2[bundle.Stored, error], clock time.Time, fn func(bundle.ListedRecord) bool, skip func(bundle.SkippedRecord)) error {
	return bundle.ListDroppedRecords(roleKeys(next), dropped, recs, clock, fn, skip)
}

// RetireNeed is [bundle.RetireNeed] under d's keys, for a server whose grants document the owner's tool does not hold. The
// projection names no admin principal, so it prices an entry for one at 1, and a retire priced so that does not act on a
// host leaves more revoked there, never less.
func RetireNeed(d Doc, rev bundle.Revocation) (price int, cut bool, admin []bool, err error) {
	return bundle.RetireNeed(roleKeys(d), rev)
}

// CarriedOriginals is [bundle.CarriedOriginals] under d's keys: the records of served that share an entry with the owner
// record carried and that no key of their role in d signed.
func CarriedOriginals(d Doc, carried bundle.Revocation, served []bundle.Stored, servers int) ([]string, error) {
	return bundle.CarriedOriginals(carried, served, roleKeys(d), servers)
}

// RetirementsFrom is [bundle.RetirementsFrom] under d's keys, by the projection that [CheckPolicyRecord] judges with. A
// server of "" judges only the records of tenant scope, and a server's name judges the records of that server and of
// tenant scope.
func RetirementsFrom(d Doc, server string, recs iter.Seq2[bundle.Stored, error]) ([]bundle.Retirement, error) {
	g := roleKeys(d)
	g.Server = server
	return bundle.RetirementsFrom(g, recs)
}

// CarryFor is what the carry reads of the change from head to next: the tenant, the keys that the change drops
// ([DroppedSigningKeys]), the projection of each policy that [CheckPolicyRecord] judges records with, which also holds its
// admin_threshold, and the keys of every key field of next.
func CarryFor(head, next Doc) bundle.CarryChange {
	return bundle.CarryChange{
		Tenant: head.Tenant, Dropped: DroppedSigningKeys(head, next), HeadKeys: roleKeys(head), NextKeys: roleKeys(next),
		PolicyKeys: lineKeys(keyFieldLines(next)),
	}
}

// keyFieldLines are the lines of every key field of d, in the order that [checker.keys] holds them to.
func keyFieldLines(d Doc) []string {
	lines := slices.Concat(adminLines(d), readLines(d))
	for _, line := range []string{d.RoutineCA, d.CAHost.RelayKey, d.NarrowingKey} {
		if line != "" {
			lines = append(lines, line)
		}
	}
	for _, field := range []List[string]{d.SyncKeys, d.BreakGlass, d.RevokedHostKeys} {
		for _, line := range field.All() {
			lines = append(lines, line)
		}
	}
	for a := range d.Agents.All() {
		lines = append(lines, a.Value.Key)
	}
	for del := range d.Delegations.All() {
		lines = append(lines, delegateLines(del.Value)...)
	}
	return lines
}

func droppedFrom(role string, head, next []string) []bundle.DroppedKey {
	kept := map[string]bool{}
	for _, k := range lineKeys(next) {
		kept[string(k.Marshal())] = true
	}
	var out []bundle.DroppedKey
	for _, k := range lineKeys(head) {
		if !kept[string(k.Marshal())] {
			out = append(out, bundle.DroppedKey{Role: role, Key: k})
		}
	}
	return out
}

func readLines(d Doc) []string {
	lines := make([]string, 0, d.ReadKeys.Len())
	for _, k := range d.ReadKeys.All() {
		lines = append(lines, k.Key)
	}
	return lines
}

func narrowingLines(d Doc) []string {
	if d.NarrowingKey == "" {
		return nil
	}
	return []string{d.NarrowingKey}
}
