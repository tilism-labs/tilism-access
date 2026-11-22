package policydoc

import (
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// CheckRootGroups is the owner's compile-time refusal of a role in a group that reaches root, kept out of [Parse] because
// the list changes between versions of a host. familyOf must not be nil, and a host it gives [rootgroups.Unknown] is judged
// by every family's groups. The refusal wraps [ErrRootGroup] as a [FieldError] at the group in the role that the host
// resolves.
func CheckRootGroups(d Doc, familyOf func(host string) rootgroups.Family) error {
	for h := range d.Hosts.All() {
		var pairs []rootgroups.Pair
		where := map[rootgroups.Pair]string{}
		for r := range d.RolesOn(h.Value) {
			role := rolePath("", r.Name)
			if _, own := h.Value.Roles.Get(r.Name); own {
				role = rolePath(h.Name, r.Name)
			}
			for i, g := range r.Value.Groups.All() {
				p := rootgroups.Pair{Account: r.Value.Account, Group: g}
				pairs = append(pairs, p)
				if _, seen := where[p]; !seen {
					where[p] = canon.PathIndex(canon.PathField(role, "groups"), i)
				}
			}
		}
		if p, refused := rootgroups.NewlyRefused(familyOf(h.Name), nil, pairs); refused {
			return refuseAt(where[p], ErrRootGroup, "host %s: account %s joins group %s", quote(h.Name), quote(p.Account), quote(p.Group))
		}
	}
	return nil
}
