package helper

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func effective(g policydoc.Grant) grantContent {
	c := contentOf(g)
	if g.Kind() == policydoc.RoutineGrant && c.ttl == 0 {
		c.ttl = policydoc.DefaultTTL
	}
	cmds := items(g.Commands)
	slices.Sort(cmds)
	c.commands = strings.Join(slices.Compact(cmds), "\x00")
	return c
}

type granted = map[grantContent]policydoc.Grant

func grantLines(was, now policydoc.Doc, push pushLine) {
	bySubject := func(d policydoc.Doc) map[[2]string]granted {
		m := map[[2]string]granted{}
		for _, g := range d.Grants.All() {
			k := [2]string{g.Who, g.As}
			if m[k] == nil {
				m[k] = granted{}
			}
			m[k][effective(g)] = g
		}
		return m
	}
	w, n := bySubject(was), bySubject(now)
	subjects := slices.Collect(maps.Keys(w))
	for k := range n {
		if _, ok := w[k]; !ok {
			subjects = append(subjects, k)
		}
	}
	slices.SortFunc(subjects, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	for _, k := range subjects {
		if !slices.Equal(sortedContents(w[k]), sortedContents(n[k])) {
			subjectLines(now, k[0], k[1], w[k], n[k], push)
		}
	}
}

func sortedContents(g granted) []grantContent {
	return slices.SortedFunc(maps.Keys(g), grantContent.compare)
}

func subjectLines(d policydoc.Doc, by, as string, was, now granted, push pushLine) {
	subject := who(by) + " as " + escape(as)
	var clauses []string
	var again servers
	for _, c := range sortedContents(now) {
		if _, ok := was[c]; ok {
			continue
		}
		if gained := unmatched(d, c, now[c], was); gained.empty() {
			again.cover(d, now[c].On)
		} else {
			clauses = append(clauses, clause(d, now[c], gained))
		}
	}
	lost := lostServers(d, was, now)
	var taken servers
	removed := 0
	for _, c := range sortedContents(was) {
		if _, ok := now[c]; ok {
			continue
		}
		gone := unmatched(d, c, was[c], now)
		for s := range lost.named {
			delete(gone.named, s)
		}
		gone.later = gone.later && !lost.later
		if gone.empty() {
			continue
		}
		removed++
		taken.merge(gone)
	}
	if len(clauses) > 0 {
		push("grants", subject, widens, "Give "+who(by)+" access to "+strings.Join(clauses, "; and to "))
	}
	if !lost.empty() {
		push("grants", subject, narrows, "Take "+whose(by)+" access as "+escape(as)+" on "+lost.line(d))
	}
	switch {
	case removed > 0:
		push("grants", subject, narrows, "Take "+strconv.Itoa(removed)+" of "+
			whose(by)+" grants as "+escape(as)+" on "+taken.line(d)+", which leaves other access as "+escape(as)+" there")
	case len(clauses) == 0 && lost.empty() && !again.empty():
		push("grants", subject, neutral, "Add a grant of "+whose(by)+" access as "+escape(as)+" on "+again.line(d)+
			", which its other grants give already")
	}
}

func unmatched(d policydoc.Doc, c grantContent, g policydoc.Grant, others granted) servers {
	terms := func(c grantContent) grantContent { c.on = ""; return c }
	var same []string
	for o, og := range others {
		if terms(o) == terms(c) {
			same = append(same, og.On)
		}
	}
	var out servers
	for h := range d.Hosts.All() {
		covered := slices.ContainsFunc(same, func(on string) bool { return policydoc.MatchHost(on, h.Name, h.Value) })
		if policydoc.MatchHost(g.On, h.Name, h.Value) && !covered {
			out.add(h.Name, g.On)
		}
	}
	if g.On == "*" && !slices.Contains(same, "*") {
		out.addLater(g.On)
	}
	return out
}

func lostServers(d policydoc.Doc, was, now granted) servers {
	first := func(g granted, covers func(on string) bool) (string, bool) {
		for _, c := range sortedContents(g) {
			if covers(g[c].On) {
				return g[c].On, true
			}
		}
		return "", false
	}
	var lost servers
	for h := range d.Hosts.All() {
		covers := func(on string) bool { return policydoc.MatchHost(on, h.Name, h.Value) }
		_, still := first(now, covers)
		if on, had := first(was, covers); had && !still {
			lost.add(h.Name, on)
		}
	}
	any := func(on string) bool { return on == "*" }
	if on, had := first(was, any); had {
		if _, still := first(now, any); !still {
			lost.addLater(on)
		}
	}
	return lost
}

func roleOn(d policydoc.Doc, h policydoc.Host, name string) (policydoc.Role, bool) {
	global, ok := d.Roles.Get(name)
	if own, mine := h.Roles.Get(name); ok && mine {
		return own, true
	}
	return global, ok
}

func clause(d policydoc.Doc, g policydoc.Grant, gained servers) string {
	upTo := func(s uint64) string { return ", up to " + duration(s) + " a login" }
	line := gained.line(d) + " as " + escape(g.As)
	switch g.Kind() {
	case policydoc.RoutineGrant:
		forced := ", with any command"
		if g.Command != "" {
			forced = ", with a forced command"
		}
		line += upTo(effective(g).ttl) + forced + ", with no approval, without an envelope"
	case policydoc.ApprovalGrant:
		line += upTo(g.Max) + ", with any command, once you approve each login, without an envelope"
	case policydoc.EnvelopeGrant:
		line += upTo(g.TTL) + ", with " + counted(g.Commands.Len(), "forced command", "forced commands") + ", with no approval"
	case policydoc.OwnerGrant:
	}
	hosts := slices.Sorted(maps.Keys(gained.named))
	if g.Kind() == policydoc.RoutineGrant {
		var root []string
		asUser := map[string][]string{}
		for _, name := range hosts {
			h, _ := d.Hosts.Get(name)
			r, ok := roleOn(d, h, g.As)
			if !ok {
				continue
			}
			root = append(root, items(r.Sudo)...)
			for u := range r.SudoAs.All() {
				asUser[u.Name] = append(asUser[u.Name], items(u.Value)...)
			}
		}
		if len(root) > 0 {
			line += ", with sudo " + commandList(root)
		}
		for _, u := range slices.Sorted(maps.Keys(asUser)) {
			if len(asUser[u]) > 0 {
				line += ", with sudo as " + escape(u) + " " + commandList(asUser[u])
			}
		}
	}
	return line + rootLine(d, hosts, func(host string) (string, bool) {
		if g.Kind() != policydoc.RoutineGrant {
			return g.As, true
		}
		h, _ := d.Hosts.Get(host)
		r, ok := roleOn(d, h, g.As)
		return r.Account, ok
	})
}

func commandList(cmds []string) string {
	cmds = slices.Compact(slices.Sorted(slices.Values(cmds)))
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = "a command outside the sudo grammar"
		if bundle.ValidCommand(c) {
			out[i] = escape(c)
		}
	}
	return sentenceList(out)
}

func roleLines(was, now policydoc.Doc, push pushLine) {
	defined := func(d policydoc.Doc) map[string]bool {
		m := map[string]bool{}
		for r := range d.Roles.All() {
			m[r.Name+"\x00"] = true
		}
		for h := range d.Hosts.All() {
			for r := range h.Value.Roles.All() {
				m[r.Name+"\x00"+h.Name] = true
			}
		}
		return m
	}
	add, gone, kept := delta(defined(was), defined(now))
	for verb, keys := range [][]string{add, gone, kept} {
		for _, k := range keys {
			name, place, _ := strings.Cut(k, "\x00")
			roleChange(was, now, name, place, verb, push)
		}
	}
}

const (
	roleAdded = iota
	roleRemoved
	roleChanged
)

func applied(d policydoc.Doc, name, place string) (policydoc.Role, bool) {
	if place == "" {
		return d.Roles.Get(name)
	}
	h, ok := d.Hosts.Get(place)
	if !ok {
		return policydoc.Role{}, false
	}
	return roleOn(d, h, name)
}

func roleChange(was, now policydoc.Doc, name, place string, verb int, push pushLine) {
	title := escape(name)
	if place != "" {
		title += " on server " + escape(place)
	}
	before, hadBefore := applied(was, name, place)
	after, hasAfter := applied(now, name, place)
	gained := roleGains(before, after)
	if hasAfter && hadBefore && before.Account != after.Account {
		gained = append(gained, "the account "+escape(after.Account))
	}
	if hasAfter && !slices.Equal(items(before.Groups), items(after.Groups)) {
		gained = append(gained, "no groups")
		if after.Groups.Len() > 0 {
			gained[len(gained)-1] = "the groups " + sentenceList(escaped(items(after.Groups)))
		}
	}
	lost := roleGains(after, before)
	if verb == roleRemoved && len(gained) == 0 && len(lost) == 0 && hasAfter {
		push("roles", title, neutral, "Remove role "+title+", which puts back the global role and changes nothing that anyone can do")
		return
	}
	if len(gained) > 0 || (verb == roleAdded && len(lost) == 0) {
		line := "Give role " + title
		if verb == roleAdded {
			line = "Add role " + title + " for the account " + escape(after.Account)
		}
		if len(gained) > 0 {
			sep := " "
			if verb == roleAdded {
				sep = ", with "
			}
			line += sep + sentenceList(gained)
		}
		var hosts []string
		for h := range now.Hosts.All() {
			_, own := h.Value.Roles.Get(name)
			_, global := now.Roles.Get(name)
			if (place == "" && !own && global) || (place == h.Name && global) {
				hosts = append(hosts, h.Name)
			}
		}
		line += rootLine(now, hosts, func(string) (string, bool) { return after.Account, true })
		if verb == roleRemoved {
			line += ", by putting the global role back"
		}
		push("roles", title, widens, line)
	}
	if len(lost) > 0 || (verb == roleRemoved && len(gained) == 0) {
		line := "Remove role " + title
		if len(lost) > 0 && (len(gained) > 0 || verb != roleRemoved) {
			line = "Take " + sentenceList(lost) + " from role " + title
		}
		push("roles", title, narrows, line)
	}
}

func roleGains(was, now policydoc.Role) []string {
	gained := func(had, has []string) []string {
		return slices.DeleteFunc(slices.Clone(has), func(c string) bool { return slices.Contains(had, c) })
	}
	var out []string
	if g := gained(items(was.Sudo), items(now.Sudo)); len(g) > 0 {
		out = append(out, "sudo "+commandList(g))
	}
	for u := range now.SudoAs.All() {
		had, _ := was.SudoAs.Get(u.Name)
		if g := gained(items(had), items(u.Value)); len(g) > 0 {
			out = append(out, "sudo as "+escape(u.Name)+" "+commandList(g))
		}
	}
	return out
}
