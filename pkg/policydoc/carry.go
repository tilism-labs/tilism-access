package policydoc

import "github.com/tilism-labs/tilism-access/pkg/bundle"

// DroppedSigningKeys are the keys that head lists in admin_keys, read_keys or narrowing_key and that next does not list in
// the same field in the same encoding, with the roles "owner", "agent" and "narrowing", in that order. The comparison is by
// exact wire encoding, because a verifier trusts a key by its encoding, so a key that next rewrites as its FIDO twin is
// dropped.
func DroppedSigningKeys(head, next Doc) []bundle.DroppedKey {
	out := droppedFrom("owner", adminLines(head), adminLines(next))
	out = append(out, droppedFrom("agent", readLines(head), readLines(next))...)
	return append(out, droppedFrom("narrowing", narrowingLines(head), narrowingLines(next))...)
}

// CarryFor is what the carry reads of the change from head to next: the tenant, the keys that the change drops
// ([DroppedSigningKeys]), and the projection of each policy that [CheckPolicyRecord] judges records with, which also holds
// its admin_threshold.
func CarryFor(head, next Doc) bundle.CarryChange {
	return bundle.CarryChange{Tenant: head.Tenant, Dropped: DroppedSigningKeys(head, next), HeadKeys: roleKeys(head), NextKeys: roleKeys(next)}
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
