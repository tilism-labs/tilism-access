package bundle

import "reflect"

// WindowChange is what a grants document does to the document it follows, as the confirm window reads it.
type WindowChange int

const (
	// WindowNarrows is a document that does not extend the one it follows; a host never arms it, because its revert
	// would give back the access that it removed. It is the zero value, so an unset WindowChange arms nothing.
	WindowNarrows WindowChange = iota
	// WindowExtends is a document that extends the one it follows, gains no member and changes no host certificate. A
	// host arms no window for it.
	WindowExtends
	// WindowArms is a document that extends the one it follows and gains a member, or changes host_cert or
	// host_cert_keep. It is the only kind that a host arms for an owner's window, or joins to a waiting one.
	WindowArms
)

func (c WindowChange) String() string {
	switch c {
	case WindowNarrows:
		return "narrows"
	case WindowExtends:
		return "extends"
	case WindowArms:
		return "arms"
	}
	return "unknown"
}

// CompareForWindow says whether next extends prev and whether it gains what arms a confirm window; prev is the applied
// document that next follows. It fails safe: every field that no rule claims is held to equality, so a field a later
// version adds narrows.
func CompareForWindow(prev, next Grants) WindowChange {
	v := compareGrants(&prev, &next)
	switch {
	case v.narrows:
		return WindowNarrows
	case v.gains:
		return WindowArms
	}
	return WindowExtends
}

type verdict struct {
	narrows bool
	gains   bool
}

func (v verdict) and(w verdict) verdict {
	return verdict{narrows: v.narrows || w.narrows, gains: v.gains || w.gains}
}

func combine(vs ...verdict) verdict {
	var all verdict
	for _, v := range vs {
		all = all.and(v)
	}
	return all
}

// The compare functions below take pointers to copies that the comparison owns. Each claims the fields that rule 2
// names for its type and then holds what is left to equality with [unclaimed].

func compareGrants(prev, next *Grants) verdict {
	joins := gainedRolesJoinNoGroup(prev.Roles, next.Roles)
	v := combine(
		changesFreely(&prev.Version, &next.Version),
		changesFreely(&prev.Previous, &next.Previous),
		changesFreely(&prev.ConfirmBy, &next.ConfirmBy),
		changeGains(&prev.HostCert, &next.HostCert),
		changeGains(&prev.HostCertKeep, &next.HostCertKeep),
		movesLater(&prev.Expires, &next.Expires),
		grows(&prev.AdminKeys, &next.AdminKeys),
		grows(&prev.BreakGlass, &next.BreakGlass),
		growsByName(&prev.Agents, &next.Agents, compareAgent),
		growsByName(&prev.Accounts, &next.Accounts, compareAccount),
		growsByName(&prev.Roles, &next.Roles, compareRole),
		growsByName(&prev.Delegations, &next.Delegations, compareDelegation),
	)
	return v.and(joins).and(unclaimed(prev, next))
}

// gainedRolesJoinNoGroup narrows when next gains a role that has groups. A host merges roles by account, so a gained
// role can put an account that exists in a group, and a group can restrict on a host that matches by group.
func gainedRolesJoinNoGroup(prev, next Entries[AccessRole]) verdict {
	for e := range next.All() {
		if _, had := prev.Get(e.Name); !had && e.Value.Groups.Len() > 0 {
			return verdict{narrows: true}
		}
	}
	return verdict{}
}

func compareAgent(prev, next *Agent) verdict {
	v := grows(&prev.Keys, &next.Keys)
	return v.and(unclaimed(prev, next))
}

func compareAccount(prev, next *Account) verdict {
	v := combine(
		grows(&prev.AdminPrincipals, &next.AdminPrincipals),
		grows(&prev.RoutinePrincipals, &next.RoutinePrincipals),
		growsBounded(&prev.Bounded, &next.Bounded),
		growsByName(&prev.Delegated, &next.Delegated, grows[string]),
	)
	return v.and(unclaimed(prev, next))
}

// compareRole leaves Groups unclaimed, so any change to it narrows: a group can restrict on a host that matches by
// group, so a gained group is not a widening.
func compareRole(prev, next *AccessRole) verdict {
	v := combine(
		grows(&prev.Sudo, &next.Sudo),
		growsByName(&prev.SudoAs, &next.SudoAs, grows[string]),
	)
	return v.and(unclaimed(prev, next))
}

func compareDelegation(prev, next *Delegation) verdict {
	v := movesLater(&prev.Expires, &next.Expires)
	return v.and(unclaimed(prev, next))
}

// claim zeroes a field in both copies, once a rule has compared it, so that [unclaimed] skips it.
func claim[T any](prev, next *T) {
	var zero T
	*prev, *next = zero, zero
}

// unclaimed narrows unless prev and next, with their claimed fields zeroed, are the same by [same], which reads an
// absent list as an empty one and a value of a kind that it does not know as a difference.
func unclaimed[T any](prev, next *T) verdict {
	return verdict{narrows: !same(reflect.ValueOf(*prev), reflect.ValueOf(*next))}
}

func changesFreely[T any](prev, next *T) verdict {
	claim(prev, next)
	return verdict{}
}

func changeGains[T comparable](prev, next *T) verdict {
	v := verdict{gains: *prev != *next}
	claim(prev, next)
	return v
}

func movesLater(prev, next *int64) verdict {
	v := verdict{narrows: *next < *prev}
	claim(prev, next)
	return v
}

// grows claims a list whose members each grant access. It narrows when next lacks a member of prev and gains when
// next has a member that prev lacks. Members are compared whole, and their order is not read.
func grows[T comparable](prev, next *List[T]) verdict {
	v := verdict{narrows: !holdsAll(*next, *prev), gains: !holdsAll(*prev, *next)}
	claim(prev, next)
	return v
}

// growsBounded is [grows] for an account's bounded lines, which sshd tries in order and takes the first that matches.
// So it also narrows when the kept lines change order, or when a gained line has the ca and principal of a kept line,
// since either can change which line a login meets.
func growsBounded(prev, next *List[Line]) verdict {
	v := verdict{
		narrows: !keepsInOrder(*prev, *next) || shadowsKept(*prev, *next),
		gains:   !holdsAll(*prev, *next),
	}
	claim(prev, next)
	return v
}

// growsByName claims a map whose members each grant access. A member that prev has and next lacks narrows, one that
// next gains gains, and a member that both have is held to member, field by field.
func growsByName[V any](prev, next *Entries[V], member func(prev, next *V) verdict) verdict {
	var v verdict
	for e := range prev.All() {
		n, kept := next.Get(e.Name)
		if !kept {
			v.narrows = true
			continue
		}
		p := e.Value
		v = v.and(member(&p, &n))
	}
	for e := range next.All() {
		if _, had := prev.Get(e.Name); !had {
			v.gains = true
		}
	}
	claim(prev, next)
	return v
}

func holdsAll[T comparable](l, of List[T]) bool {
	for _, x := range of.All() {
		if !listHas(l, x) {
			return false
		}
	}
	return true
}

// keepsInOrder reports whether the lines of next that prev holds are prev's lines exactly, in prev's order. A
// subsequence test is not enough: a document may repeat a line, and [B, A, B] after [A, B] holds A and B in order while
// a login now meets B first.
func keepsInOrder(prev, next List[Line]) bool {
	i := 0
	for _, l := range next.All() {
		if !listHas(prev, l) {
			continue
		}
		if i == prev.Len() || l != prev.At(i) {
			return false
		}
		i++
	}
	return i == prev.Len()
}

// shadowsKept reports whether next gains a line, one that prev does not hold whole, with the ca and principal of a
// line of prev.
func shadowsKept(prev, next List[Line]) bool {
	for _, l := range next.All() {
		if listHas(prev, l) {
			continue
		}
		for _, k := range prev.All() {
			if l.CA == k.CA && l.Principal == k.Principal {
				return true
			}
		}
	}
	return false
}
