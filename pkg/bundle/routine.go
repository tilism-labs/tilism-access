package bundle

import "time"

type RoutinePrincipal struct {
	Name string
	// NotAfter is a Unix time in seconds, and 0 for a principal with no end of its own. The renderer writes a delegate's
	// principal with it as expiry-time, so sshd drops it on time even if apply has stopped running.
	NotAfter int64
}

// RoutinePrincipalsAt returns the principals that a routine certificate may name to log in to account at the time at,
// which is apply's time high-water mark and not the host's wall clock, so that turning the clock back revives nothing.
// The renderer calls this and never reads RoutinePrincipals or Delegated for access.
func (g Grants) RoutinePrincipalsAt(account string, at time.Time) []RoutinePrincipal {
	a, ok := g.Accounts.Get(account)
	if !ok {
		return nil
	}
	out := make([]RoutinePrincipal, 0, a.RoutinePrincipals.Len())
	index := map[string]int{}
	add := func(name string, notAfter int64) {
		i, seen := index[name]
		switch {
		case !seen:
			index[name] = len(out)
			out = append(out, RoutinePrincipal{name, notAfter})
		case out[i].NotAfter != 0 && notAfter > out[i].NotAfter:
			out[i].NotAfter = notAfter
		}
	}
	for _, p := range a.RoutinePrincipals.All() {
		add(p, 0)
	}
	for e := range a.Delegated.All() {
		d, held := g.Delegations.Get(e.Name)
		// A delegate's principal ends with the delegation or with the document, whichever is sooner, and sshd enforces that end even if apply has stopped.
		end := min(d.Expires, g.Expires)
		if !held || at.Unix() >= end {
			continue
		}
		for _, p := range e.Value.All() {
			add(p, end)
		}
	}
	return out
}
