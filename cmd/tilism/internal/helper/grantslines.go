package helper

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/bundle/tie"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// login is 1 way in to an account of a grants document: a principal of a certificate, or a bounded line. As a key of
// what a policy compiles to, it has no principal, since the principal is the account at the server.
type login struct {
	account                      string
	way                          int
	ca, principal, command, from string
}

const (
	wayAdmin = iota
	wayRoutine
	wayBounded
	wayDelegated
)

const routineCA = "routine"

var rootOrder = [...]int{wayAdmin: 0, wayRoutine: 1, wayDelegated: 2, wayBounded: 3}

func (l login) compare(o login, rank func(int) int) int {
	return cmp.Or(cmp.Compare(l.account, o.account), cmp.Compare(rank(l.way), rank(o.way)), cmp.Compare(l.ca, o.ca),
		cmp.Compare(l.principal, o.principal), cmp.Compare(l.command, o.command), cmp.Compare(l.from, o.from))
}

func byLogin(a, b login) int { return a.compare(b, func(w int) int { return w }) }
func byRoute(a, b login) int { return a.compare(b, func(w int) int { return rootOrder[w] }) }

func logins(name string, a bundle.Account) map[login]bool {
	out := map[login]bool{}
	for _, p := range a.AdminPrincipals.All() {
		out[login{account: name, way: wayAdmin, principal: p}] = true
	}
	for _, p := range a.RoutinePrincipals.All() {
		out[login{account: name, way: wayRoutine, principal: p}] = true
	}
	for d := range a.Delegated.All() {
		for _, p := range d.Value.All() {
			out[login{account: name, way: wayDelegated, ca: d.Name, principal: p}] = true
		}
	}
	for _, l := range a.Bounded.All() {
		out[login{name, wayBounded, l.CA, l.Principal, l.Command, l.From}] = true
	}
	return out
}

func (l login) routeText(server string) string {
	way := [...]string{wayAdmin: "an admin certificate", wayRoutine: "a routine certificate",
		wayDelegated: "a certificate of the delegation " + escape(l.ca), wayBounded: "a bounded line of the delegation " + escape(l.ca)}[l.way]
	if l.way == wayBounded && l.ca == routineCA {
		way = "a bounded line of the routine CA"
	}
	s := "account " + escape(l.account) + " on server " + escape(server) + ", through " + way + " for the principal " +
		escape(l.principal)
	if l.way != wayBounded {
		return s
	}
	if l.command == "" {
		s += ", with no forced command"
	} else {
		s += ", forcing the command " + quoteText(l.command)
	}
	return s + ", from " + addresses(l.from)
}

func (l login) headlineText() string {
	p := escape(l.principal)
	switch l.way {
	case wayAdmin:
		return p + " with an admin key's certificate"
	case wayRoutine:
		return p + " with the routine CA's certificate"
	case wayDelegated:
		return p + ", which delegation " + escape(l.ca) + " added"
	}
	signer, command := "delegation "+escape(l.ca)+"'s", ", with any command)"
	if l.ca == routineCA {
		signer = "the routine CA's"
	}
	if l.command != "" {
		command = ", with a forced command)"
	}
	return p + " with " + signer + " certificate (" + fromAddresses(l.from) + command
}

func reportRoot(r *report, was, now bundle.Grants) {
	routes := func(g bundle.Grants) map[login]bool {
		reach, out := g.RootReaching(), map[login]bool{}
		for e := range g.Accounts.All() {
			if _, ok := reach[e.Name]; ok {
				maps.Copy(out, logins(e.Name, e.Value))
			}
		}
		return out
	}
	w, n := routes(was), routes(now)
	for _, x := range slices.SortedFunc(maps.Keys(n), byRoute) {
		if !w[x] {
			r.push(gkRootAccess, added, "root access", x.routeText(now.Server))
			r.note(gkRootAccess, flagged, x.routeText(now.Server))
		}
	}
	for _, x := range slices.SortedFunc(maps.Keys(w), byRoute) {
		if !n[x] {
			r.push(gkRootAccess, removed, "root access", x.routeText(was.Server))
		}
	}
	for _, a := range [][3]string{{"root account", was.RootAccount, now.RootAccount},
		{"break-glass account", was.BreakGlassAccount, now.BreakGlassAccount}} {
		switch {
		case a[1] == a[2]:
		case a[1] == "":
			r.push(gkRootAccess, added, a[0], escape(a[2]))
		case a[2] == "":
			r.push(gkRootAccess, removed, a[0], escape(a[1]))
		default:
			r.push(gkRootAccess, changed, a[0], escape(a[1])+" to "+escape(a[2]))
		}
	}
}

func grantsLines(g bundle.Grants, base *bundle.Grants, stored bool, r *report, tied, before *policydoc.Doc) []headline {
	server := escape(g.Server)
	var out []headline
	whole := func(line string) { out = append(out, newHeadline("", server, 0, widens, line)) }
	switch {
	case base == nil && stored:
		whole("Apply the access rules of server " + server + " in full, because the stored ones are not what these follow or replace")
	case base == nil:
		whole("Apply the access rules of server " + server + " in full, because none for it are stored here")
	default:
		// Under the stored policy itself every change brings the server up to it; under a new one, only a base that the
		// stored policy does not compile to is behind it.
		behind := before == tied || (before != nil && tie.Check(*before, *base) != nil)
		if nouns := copied(*base, g, r); len(nouns) > 0 && behind {
			whole("Bring the access rules of server " + server + " up to your policy, which changes " + sentenceList(nouns))
		}
	}
	out = append(out, accountLines(g, base, server, tied, before)...)
	return append(out, hostCertLines(g, base, server)...)
}

func copied(base, g bundle.Grants, r *report) []string {
	var nouns []string
	for _, w := range r.rows {
		n := grantsNouns[w.kind]
		if w.act != flagged && w.kind != gkAccounts && w.kind != gkRootAccess && w.kind != gkHostCert &&
			(len(nouns) == 0 || nouns[len(nouns)-1] != n) {
			nouns = append(nouns, n)
		}
	}
	if base.RootAccount != g.RootAccount || base.BreakGlassAccount != g.BreakGlassAccount {
		nouns = append(nouns, "the root and break-glass accounts")
	}
	return nouns
}

func compiled(d *policydoc.Doc, server string) map[login]bool {
	out := map[login]bool{}
	if d == nil {
		return out
	}
	h, ok := d.Hosts.Get(server)
	if !ok {
		return out
	}
	for _, g := range d.Grants.All() {
		if !policydoc.MatchHost(g.On, server, h) {
			continue
		}
		switch g.Kind() {
		case policydoc.OwnerGrant, policydoc.ApprovalGrant:
			out[login{account: g.As, way: wayAdmin}] = true
		case policydoc.EnvelopeGrant:
			for _, c := range g.Commands.All() {
				out[login{account: names.RootAccount, way: wayBounded, ca: routineCA, command: c}] = true
			}
		case policydoc.RoutineGrant:
			agent, _ := d.Agents.Get(g.Who)
			for role := range d.RolesOn(h) {
				switch {
				case role.Name != g.As:
				case g.Command == "" && agent.From == "":
					out[login{account: role.Value.Account, way: wayRoutine}] = true
				default:
					out[login{role.Value.Account, wayBounded, routineCA, "", g.Command, agent.From}] = true
				}
			}
		}
	}
	for e := range d.Delegations.All() {
		s := e.Value.Scope
		if !canon.ListHas(s.Kinds, "cert") || !slices.ContainsFunc(items(s.Hosts), func(on string) bool {
			return policydoc.MatchHost(on, server, h)
		}) {
			continue
		}
		commands := items(s.Commands)
		if len(commands) == 0 {
			commands = []string{""}
		}
		for _, a := range s.Accounts.All() {
			for _, c := range commands {
				out[login{account: a, way: wayBounded, ca: e.Name, command: c}] = true
			}
		}
	}
	if h.RootAccount != "" {
		maps.DeleteFunc(out, func(l login, _ bool) bool { return l.account == names.RootAccount })
	}
	return out
}

func accountLines(g bundle.Grants, base *bundle.Grants, server string, tied, before *policydoc.Doc) []headline {
	next, prior := compiled(tied, g.Server), compiled(before, g.Server)
	gives := func(account string, l login) (bool, bool) {
		at := strings.LastIndexByte(l.principal, '@')
		if l.way == wayDelegated || at < 0 || l.principal[:at] != account || l.principal[at+1:] != g.Server {
			return false, false
		}
		l.principal = ""
		return next[l], prior[l]
	}
	o := bundle.Grants{}
	if base != nil {
		o = *base
	}
	was, now := byName(o.Accounts), byName(g.Accounts)
	var out []headline
	for _, name := range unionNames(was, now) {
		w, n := logins(name, was[name]), logins(name, now[name])
		var own, behind, taken []string
		for _, l := range slices.SortedFunc(maps.Keys(n), byLogin) {
			inNext, inPrior := gives(name, l)
			switch {
			case w[l]:
			case !inNext:
				own = append(own, l.headlineText())
			case inPrior && base != nil:
				behind = append(behind, l.headlineText())
			}
		}
		for _, l := range slices.SortedFunc(maps.Keys(w), byLogin) {
			if inNext, inPrior := gives(name, l); !n[l] && (inNext || !inPrior) {
				taken = append(taken, l.headlineText())
			}
		}
		account := escape(name)
		tell := func(c class, verb string, items []string, middle, end string) {
			if len(items) > 0 {
				out = append(out, newHeadline("accounts", account, 0, c, verb+sentenceList(items)+middle+account+" on "+server+end))
			}
		}
		tell(widens, "Let ", own, " log in to ", ", which no grant of your policy gives")
		tell(widens, "Let ", behind, " log in to ", ", which your policy gives and the stored access rules lacked")
		tell(narrows, "Stop ", taken, " logging in to ", "")
	}
	return out
}

func hostCertLines(g bundle.Grants, base *bundle.Grants, server string) []headline {
	var out []headline
	if g.HostCert != "" {
		k := certifiedKey(g)
		if base == nil || base.HostCert == "" || secret(certifiedKey(*base)) != secret(k) {
			out = append(out, newHeadline("host_cert", server, 0, widens, "Vouch for the host key of server "+server+" ("+fp(k)+")"))
		}
	}
	if keep := g.HostCertKeep; (base == nil && keep) || (base != nil && base.HostCertKeep != keep) {
		line := "Stop server " + server + " serving the host certificate it has"
		if keep {
			line = "Let server " + server + " keep serving the host certificate it has"
		}
		out = append(out, newHeadline("host_cert_keep", server, 0, widens, line))
	}
	return out
}
