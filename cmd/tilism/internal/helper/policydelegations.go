package helper

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const delegateKey = "delegate key"

func longest(s policydoc.Scope) uint64 {
	if s.MaxTTL != 0 {
		return s.MaxTTL
	}
	return policydoc.MaxTTL
}

func targets(on []string) string {
	out := make([]string, len(on))
	for i, t := range on {
		out[i] = target(t)
	}
	return listOr(out, "none")
}

func scopeText(d policydoc.Delegation) []string {
	s := d.Scope
	agents, commands := "any agent", "any command"
	if s.Agents.Len() > 0 {
		agents = "agents " + strings.Join(escaped(items(s.Agents)), ", ")
	}
	if s.Commands.Len() > 0 {
		commands = "commands " + forcedCommands(items(s.Commands))
	}
	return []string{"hosts " + targets(items(s.Hosts)), "kinds " + listOr(escaped(items(s.Kinds)), "none"),
		"accounts " + listOr(escaped(items(s.Accounts)), "none"), agents, commands}
}

func longestText(s policydoc.Scope) string {
	t := "longest certificate " + strconv.FormatUint(longest(s), 10) + " seconds"
	if s.MaxTTL == 0 {
		t += " (the default)"
	}
	return t
}

func delegationReach(d policydoc.Delegation) string {
	return strings.Join(append(scopeText(d), "quorum "+strconv.FormatUint(d.Quorum, 10), longestText(d.Scope),
		"expires "+moment(d.Expires)), ", ")
}

var delegationShown = shown[policydoc.Delegation]{
	func(d policydoc.Delegation) string {
		keys := items(d.Keys)
		for i, k := range keys {
			keys[i] = keyText(k)
		}
		parts := []string{"keys " + strings.Join(keys, ", "), "held by host " + optional(d.Host),
			"quorum " + strconv.FormatUint(d.Quorum, 10), "expires " + moment(d.Expires)}
		return strings.Join(append(append(parts, scopeText(d)...), longestText(d.Scope)), ", ")
	},
	func(a, b policydoc.Delegation) []string {
		s, t := a.Scope, b.Scope
		eq := func(x, y policydoc.List[string]) bool { return slices.Equal(items(x), items(y)) }
		return differing(diff{"keys", !maps.Equal(secrets(items(a.Keys)), secrets(items(b.Keys)))},
			diff{"quorum", a.Quorum != b.Quorum}, diff{"expires", a.Expires != b.Expires}, diff{"held by host", a.Host != b.Host},
			diff{"hosts", !eq(s.Hosts, t.Hosts)}, diff{"kinds", !eq(s.Kinds, t.Kinds)}, diff{"accounts", !eq(s.Accounts, t.Accounts)},
			diff{"agents", !eq(s.Agents, t.Agents)}, diff{"commands", !eq(s.Commands, t.Commands)},
			diff{"longest certificate", s.MaxTTL != t.MaxTTL})
	},
}

func secrets(lines []string) map[string]bool {
	m := map[string]bool{}
	for _, l := range lines {
		m[secret(l)] = true
	}
	return m
}

func widened(doc policydoc.Doc, d policydoc.Delegation, wasDoc policydoc.Doc, was policydoc.Delegation) []string {
	gains := func(old, now []string) bool {
		return slices.ContainsFunc(now, func(x string) bool { return !slices.Contains(old, x) })
	}
	reached := func(doc policydoc.Doc, on policydoc.List[string]) (out []string) {
		for h := range doc.Hosts.All() {
			if doc.CoversHost(on, h.Name) {
				out = append(out, h.Name)
			}
		}
		return out
	}
	allowed := func(doc policydoc.Doc, agents policydoc.List[string]) (out []string) {
		for a := range doc.Agents.All() {
			if agents.Len() == 0 || canon.ListHas(agents, a.Name) {
				out = append(out, a.Name)
			}
		}
		return out
	}
	s, w := d.Scope, was.Scope
	return differing(diff{"hosts", gains(reached(wasDoc, w.Hosts), reached(doc, s.Hosts))},
		diff{"kinds", gains(items(w.Kinds), items(s.Kinds))}, diff{"accounts", gains(items(w.Accounts), items(s.Accounts))},
		diff{"agents", gains(allowed(wasDoc, w.Agents), allowed(doc, s.Agents))},
		diff{"commands", w.Commands.Len() > 0 && (s.Commands.Len() == 0 || gains(items(w.Commands), items(s.Commands)))},
		diff{"expires", d.Expires > was.Expires}, diff{"quorum", d.Quorum < was.Quorum},
		diff{"longest certificate", longest(s) > longest(w)})
}

type holder struct {
	id string
	d  policydoc.Delegation
}

func reportDelegations(r *report, was, now policydoc.Doc) {
	w, n := byName(was.Delegations), byName(now.Delegations)
	held := func(m map[string]policydoc.Delegation) map[[2]string]string {
		out := map[[2]string]string{}
		for _, d := range m {
			for _, k := range d.Keys.All() {
				if d.Host != "" {
					out[[2]string{d.Host, secret(k)}] = k
				}
			}
		}
		return out
	}
	before, after := held(w), held(n)
	for a, from := range []map[[2]string]string{after, before} {
		against := []map[[2]string]string{before, after}[a]
		for _, at := range slices.SortedFunc(maps.Keys(from), func(x, y [2]string) int { return strings.Compare(x[0]+"\x00"+x[1], y[0]+"\x00"+y[1]) }) {
			if _, ok := against[at]; !ok {
				r.note(pkDelegations, action(a), delegateKey+" "+fp(from[at])+" held by host "+escape(at[0]))
			}
		}
	}
	holders := map[string]holder{}
	for e := range was.Delegations.All() {
		for _, k := range e.Value.Keys.All() {
			holders[secret(k)] = holder{e.Name, e.Value}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(n)) {
		d := n[id]
		_, existed := w[id]
		var unheld []string
		for _, k := range d.Keys.All() {
			h, ok := holders[secret(k)]
			remark := ""
			switch {
			case ok && h.d.Host != "" && d.Host == "":
				remark = "no longer held by host " + escape(h.d.Host) + ", now with " + delegationReach(d)
			case ok && h.id != id:
				if f := widened(now, d, was, h.d); len(f) > 0 {
					remark = "moved from delegation " + escape(h.id) + ", widening " + strings.Join(f, ", ")
				}
			case ok:
			case !existed:
				unheld = append(unheld, fp(k))
			case d.Host == "":
				r.nameKey(pkDelegations, added, delegateKey, k)
			}
			if remark != "" {
				r.note(pkDelegations, added, delegateKey+" "+fp(k)+" ("+remark+")")
			}
		}
		if len(unheld) > 0 {
			label := delegateKey
			if len(unheld) > 1 {
				label += "s"
			}
			r.noteKeys(pkDelegations, added, len(unheld), label+" "+sentenceList(unheld)+" (in a new delegation with "+
				delegationReach(d)+")")
		}
	}
	_, _, kept := delta(w, n)
	for _, id := range kept {
		if f := widened(now, n[id], was, w[id]); len(f) > 0 {
			r.note(pkDelegations, changed, "delegation "+escape(id)+" ("+strings.Join(f, ", ")+")")
		}
	}
	pushNamed(r, pkDelegations, "delegation", w, n, delegationShown)
}

func delegationLines(was, now policydoc.Doc, push func(field, subject string, c class, line string)) {
	w, n := byName(was.Delegations), byName(now.Delegations)
	add, gone, kept := delta(w, n)
	for _, id := range add {
		push("delegations", escape(id), widens, delegationLine(now, id, n[id], items(n[id].Keys)))
	}
	for _, id := range gone {
		push("delegations", escape(id), narrows, "Remove delegation "+escape(id))
	}
	for _, id := range kept {
		d, o := n[id], w[id]
		had := secrets(items(o.Keys))
		newKeys := slices.DeleteFunc(items(d.Keys), func(k string) bool { return had[secret(k)] })
		grew := slices.DeleteFunc(widened(now, d, was, o), func(f string) bool {
			return (f == "hosts" && slices.Equal(items(d.Scope.Hosts), items(o.Scope.Hosts))) ||
				(f == "agents" && slices.Equal(items(d.Scope.Agents), items(o.Scope.Agents)))
		})
		switch f := delegationShown.differ(o, d); {
		case len(grew) > 0 || len(newKeys) > 0 || (o.Host != "" && d.Host != o.Host):
			push("delegations", escape(id), widens, delegationLine(now, id, d, newKeys))
		case len(f) > 0:
			push("delegations", escape(id), narrows, "Narrow what delegation "+escape(id)+" may sign, in "+sentenceList(f))
		}
	}
}

func delegationLine(doc policydoc.Doc, id string, d policydoc.Delegation, keys []string) string {
	var on servers
	for _, t := range d.Scope.Hosts.All() {
		on.cover(doc, t)
	}
	kinds := items(d.Scope.Kinds)
	for i, k := range kinds {
		kinds[i] = map[string]string{"cert": "certificates", "policy": "access rules"}[k]
		if kinds[i] == "" {
			kinds[i] = "another kind of document"
		}
	}
	accounts, agents, commands := ", for no account", ", for any agent", ", with any command"
	if d.Scope.Accounts.Len() > 0 {
		accounts = ", as " + sentenceList(escaped(items(d.Scope.Accounts)))
	}
	if d.Scope.Agents.Len() > 0 {
		agents = ", for " + sentenceList(escaped(items(d.Scope.Agents)))
	}
	if n := d.Scope.Commands.Len(); n > 0 {
		commands = ", with " + counted(n, "forced command", "forced commands")
	}
	line := "Let delegation " + escape(id) + " sign " + sentenceList(kinds) + " for " + on.line(doc) + accounts + agents +
		commands + ", up to " + duration(longest(d.Scope)) + " a certificate, until " + moment(d.Expires) +
		", with a quorum of " + strconv.FormatUint(d.Quorum, 10) + " of " + counted(d.Keys.Len(), "key", "keys")
	if d.Host != "" {
		line += ", held by server " + escape(d.Host)
	}
	if len(keys) == 0 {
		return line
	}
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i], _ = keyName(parsedKey(k), &doc)
	}
	return opened(line, names...)
}
