package bundle

import (
	"fmt"
	"slices"
)

// CarriedOriginals are the IDs, in ascending order, of the records of served that a later retire of the carried record must
// also name, so 1 retire ends both on a host that holds the original. A served record that does not load or hash to its ID
// is [ErrUnloadable], never left out, since an original left out stays in force. Counts past [checkCarryBounds] are an
// [ErrLimit], read first.
func CarriedOriginals(carried Revocation, served []Stored, current Grants, servers int) ([]string, error) {
	if err := checkCarryBounds(servers, len(served)); err != nil {
		return nil, err
	}
	entries := make(map[Target]bool, carried.Add.Len())
	for _, t := range carried.Add.All() {
		t.Of = Ref{}
		entries[t] = true
	}
	s := newScope(current)
	var out []string
	for i, st := range served {
		if st.Load == nil {
			return nil, fmt.Errorf("record %d: %w", i, refuse(ErrUnloadable, "no way to load the bytes"))
		}
		raw, err := st.bytes()
		if err != nil {
			return nil, fmt.Errorf("record %d: %w: %w", i, ErrUnloadable, err)
		}
		rev, _, err := readRecord(st.Namespace, raw)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		if isOriginal(rev, carried, entries) && !signedByCurrent(s, rev.Role, st) {
			out = append(out, st.ID)
		}
	}
	slices.Sort(out)
	return out, nil
}

// isOriginal reports whether rev could be an original of carried, by what it holds: a role that a dropped key can have
// signed, a scope that carried's reaches, no retire, and 1 entry of carried's.
func isOriginal(rev, carried Revocation, entries map[Target]bool) bool {
	if rev.Tenant != carried.Tenant || (rev.Scope != carried.Scope && rev.Scope != scopeTenant) || rev.Retire.Len() > 0 {
		return false
	}
	if rev.Role != "owner" && rev.Role != "narrowing" && rev.Role != "agent" {
		return false
	}
	for _, t := range rev.Add.All() {
		t.Of = Ref{}
		if entries[t] {
			return true
		}
	}
	return false
}

func signedByCurrent(s scope, role string, st Stored) bool {
	keys, _ := s.roleKeys(role)
	return countKeys(keys, st.Signers) > 0
}
