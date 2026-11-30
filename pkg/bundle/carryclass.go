package bundle

import (
	"github.com/tilism-labs/tilism-access/internal/names"
)

// A scope reads of an entry only its kind, its CA's blob and secret, its key's secret, its principal and that principal's account,
// its ID, and whether a serial lacks `not_after`, so a run judges 1 entry of each class of entries that differ only in values no
// scope holds.

// classUniverse is every value of an entry that some scope of a run holds in a set that it reads an entry by, by kind of
// value.
type classUniverse struct {
	cas, keys, principals, accounts, ids map[string]bool
}

func newClassUniverse() classUniverse {
	return classUniverse{cas: map[string]bool{}, keys: map[string]bool{}, principals: map[string]bool{}, accounts: map[string]bool{}, ids: map[string]bool{}}
}

// widen adds to u every value of an entry that s reads in a set, so that the classes of u are ones that s reads alike. A
// set that s reads an entry by and that is not added here would let 2 entries that s tells apart share a class.
func (u classUniverse) widen(s *scope) {
	u.cas[s.routine] = true
	addAll(u.cas, s.admins)
	for b := range s.delegates {
		u.cas[b] = true
	}
	addAll(u.keys, s.adminSecrets)
	addAll(u.keys, s.breakGlassSecrets)
	addAll(u.keys, s.agentSecrets)
	addAll(u.principals, s.adminPrincipals)
	u.accounts[s.g.RootAccount] = true
	u.accounts[s.g.BreakGlassAccount] = true
	addAll(u.ids, s.agentNames)
}

func addAll(to, from map[string]bool) {
	for v := range from {
		to[v] = true
	}
}

// heldValue is a value of an entry when the universe holds it, and the zero heldValue when it does not, so that every value
// that no scope holds is 1 value.
type heldValue struct {
	v    string
	held bool
}

func heldIn(set map[string]bool, v string) heldValue {
	if set[v] {
		return heldValue{v, true}
	}
	return heldValue{}
}

// entryClass is what every scope of a run reads of 1 entry, so 2 entries of 1 class get the same answer from every scope of the run.
// A class says nothing of what no scope reads: the serial, the command and the expiry.
type entryClass struct {
	kind                                      targetKind
	ca, caSecret, key, principal, account, id heldValue
	openSerial                                bool
}

func (u classUniverse) classOf(it item) entryClass {
	account, _ := names.SplitPrincipal(it.principal)
	c := entryClass{
		kind:       it.kind,
		ca:         heldIn(u.cas, blob(it.ca)),
		principal:  heldIn(u.principals, it.principal),
		account:    heldIn(u.accounts, account),
		id:         heldIn(u.ids, it.id),
		openSerial: it.kind == tSerial && it.notAfter == 0,
	}
	if it.kind == tKey {
		c.key = heldIn(u.keys, secretOfKey(it.key))
	} else {
		// A render's skips match a CA by its secret ([scope.skip]), which u.keys holds of every admin key.
		c.caSecret = heldIn(u.keys, secretOfKey(it.ca))
	}
	return c
}

// entryClasses are the classes of a record's entries: reps holds 1 entry of each class, the first of it, in the order of
// those entries, and of is the class of each entry by position, as an index into reps.
type entryClasses struct {
	reps []item
	of   []int
}

func (u classUniverse) classes(items []item) entryClasses {
	index := map[entryClass]int{}
	c := entryClasses{of: make([]int, len(items))}
	for i, it := range items {
		k := u.classOf(it)
		n, ok := index[k]
		if !ok {
			n = len(c.reps)
			index[k] = n
			c.reps = append(c.reps, it)
		}
		c.of[i] = n
	}
	return c
}
