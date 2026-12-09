package helper

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type pushLine func(field, subject string, c class, line string)

func policyLines(was, now policydoc.Doc, stored bool) []headline {
	held := map[string]bool{
		"admin_keys":        !slices.Equal(policydoc.AdminView(was), policydoc.AdminView(now)),
		"admin_threshold":   was.AdminThreshold != now.AdminThreshold,
		"break_glass":       !slices.Equal(policydoc.BreakGlassView(was), policydoc.BreakGlassView(now)),
		"grants":            policydoc.OwnerGrantsMove(was, now),
		"read_keys":         !slices.Equal(policydoc.ReadView(was), policydoc.ReadView(now)),
		"revoked_host_keys": len(policydoc.DroppedRevokedHostKeys(was, now)) > 0,
		"services":          was.Services.ConsoleURL != now.Services.ConsoleURL,
	}
	var out []headline
	push := func(field, subject string, c class, line string) {
		h := newHeadline(field, subject, 0, c, line)
		// A change that the head's threshold must sign never folds, because a thief would hide it.
		h.mayFold = h.mayFold && !held[field]
		out = append(out, h)
	}
	keyLines(was, now, push)
	documentLines(was, now, stored, push)
	agentLines(was, now, push)
	delegationLines(was, now, push)
	grantLines(was, now, push)
	hostLines(was, now, push)
	roleLines(was, now, push)
	return out
}

func opened(line string, values ...string) string {
	return line + " (" + strings.Join(values, ", ") + ")"
}

func sealLine(r policydoc.ReadKey) []string {
	if r.SealKey == "" {
		return nil
	}
	return []string{"seal key " + sealFingerprint(r.SealKey)}
}

func headName(line string, d policydoc.Doc) string {
	n, _ := keyName(parsedKey(line), &d)
	return n
}

func keyLines(was, now policydoc.Doc, push pushLine) {
	wa, na := bySecret(items(was.AdminKeys), adminLine), bySecret(items(now.AdminKeys), adminLine)
	wr, nr := bySecret(items(was.ReadKeys), readLine), bySecret(items(now.ReadKeys), readLine)
	aAdd, aGone, aKept := delta(wa, na)
	rAdd, rGone, rKept := delta(wr, nr)
	pick := func(m map[string]policydoc.AdminKey, ids []string) (out []policydoc.AdminKey) {
		for _, id := range ids {
			out = append(out, m[id])
		}
		return slices.DeleteFunc(out, func(a policydoc.AdminKey) bool { return a.Kind == policydoc.KindRecovery })
	}
	for side, sets := range [2]struct {
		admins []policydoc.AdminKey
		reads  []string
		m      map[string]policydoc.ReadKey
		doc    policydoc.Doc
	}{{pick(na, aAdd), rAdd, nr, now}, {pick(wa, aGone), rGone, wr, was}} {
		lone := make([]policydoc.ReadKey, 0, len(sets.reads))
		for _, id := range sets.reads {
			lone = append(lone, sets.m[id])
		}
		for _, a := range sets.admins {
			i := slices.IndexFunc(lone, func(r policydoc.ReadKey) bool { return r.Device == a.Label })
			switch {
			case i >= 0 && side == 0:
				keys := append([]string{"admin key " + fp(a.Key), "read key " + fp(lone[i].Key)}, sealLine(lone[i])...)
				push("admin_keys", escape(a.Label), widens, opened("Add "+escape(a.Label)+" to your account", keys...))
			case i >= 0:
				push("admin_keys", escape(a.Label), narrows, "Remove "+escape(a.Label)+" from your account")
			case side == 0:
				push("admin_keys", escape(a.Label), widens, opened("Let "+headName(a.Key, now)+" approve changes", fp(a.Key)))
			default:
				push("admin_keys", escape(a.Label), narrows, "Remove "+headName(a.Key, was))
			}
			if i >= 0 {
				lone = slices.Delete(lone, i, i+1)
			}
		}
		for _, r := range lone {
			if side == 0 {
				push("read_keys", escape(r.Device), widens,
					opened("Let "+headName(r.Key, now)+" read your account", append([]string{fp(r.Key)}, sealLine(r)...)...))
			} else {
				push("read_keys", escape(r.Device), narrows, "Remove "+headName(r.Key, was))
			}
		}
	}
	for _, id := range aKept {
		o, n := wa[id], na[id]
		recovery := o.Kind == policydoc.KindRecovery || n.Kind == policydoc.KindRecovery
		if !recovery && wire(o.Key) != wire(n.Key) {
			push("admin_keys", escape(o.Label), widens, opened("Replace "+escape(o.Label)+"'s admin key", fp(n.Key)))
		}
		if o.Label != n.Label {
			push("admin_keys", escape(o.Label), neutral,
				opened("Rename "+escape(o.Label)+"'s admin key to "+escape(n.Label), fp(n.Key)))
		}
		if !recovery && o.Kind != n.Kind {
			push("admin_keys", escape(n.Label), neutral, opened("Change how "+escape(n.Label)+"'s admin key is held from "+
				escape(o.Kind)+" to "+escape(n.Kind), fp(n.Key)))
		}
	}
	for _, id := range rKept {
		o, n := wr[id], nr[id]
		if o.Device != n.Device {
			push("read_keys", escape(o.Device), neutral,
				opened("Rename "+escape(o.Device)+"'s read key to "+escape(n.Device), fp(n.Key)))
		}
		switch {
		case sealPoint(o) == sealPoint(n):
		case n.SealKey != "":
			push("read_keys", escape(n.Device), widens,
				opened("Give "+escape(n.Device)+"'s read key a new seal key", sealFingerprint(n.SealKey)))
		default:
			push("read_keys", escape(n.Device), widens, "Remove the seal key of "+escape(n.Device)+"'s read key")
		}
	}
	recoveryLines(was, now, push)
}

func labelOf(d policydoc.Doc, line string) (string, bool) {
	for _, a := range d.AdminKeys.All() {
		if wire(a.Key) == wire(line) {
			return escape(a.Label), true
		}
	}
	return "", false
}

func recoveryLines(was, now policydoc.Doc, push pushLine) {
	against := func(line string) string {
		if len(was.RecoveryKeys()) > 0 {
			return line + ", which needs a recovery key's signature"
		}
		return line
	}
	wr, nr := byWire(was.RecoveryKeys()), byWire(now.RecoveryKeys())
	add, gone, _ := delta(wr, nr)
	for _, id := range add {
		label, _ := labelOf(now, nr[id])
		line := "Add recovery key " + label
		if _, ok := labelOf(was, nr[id]); ok {
			line = "Make " + label + "'s admin key a recovery key"
		}
		push("admin_keys", label, widens, opened(against(line), fp(nr[id])))
	}
	for _, id := range gone {
		label, _ := labelOf(was, wr[id])
		line := "Remove recovery key " + label
		if _, ok := labelOf(now, wr[id]); ok {
			line = "Stop " + label + "'s admin key being a recovery key"
		}
		push("admin_keys", label, narrows, against(line))
	}
	if o, n := was.AdminThreshold, now.AdminThreshold; o != n {
		of := func(t uint64, d policydoc.Doc) string {
			return strconv.FormatUint(t, 10) + " of " + counted(d.AdminKeys.Len(), "admin key", "admin keys")
		}
		c, line := widens, "Let "+of(n, now)+" approve changes"
		switch {
		case o == 0:
		case n < o:
			line += ", instead of " + of(o, was)
		default:
			c, line = narrows, "Require "+of(n, now)+" to approve changes, instead of "+of(o, was)
		}
		push("admin_threshold", "threshold", c, against(line))
	}
}

func documentLines(was, now policydoc.Doc, stored bool, push pushLine) {
	add, gone := keyChanges(items(was.BreakGlass), items(now.BreakGlass))
	for _, l := range add {
		push("break_glass", fp(l), widens, "Add emergency key "+fp(l)+" for every server")
	}
	for _, l := range gone {
		push("break_glass", fp(l), narrows, "Remove emergency key "+fp(l))
	}
	o, n := was.CAHost, now.CAHost
	relay := func() string { return "relay key " + fp(n.RelayKey) }
	switch {
	case o.Name == "" && n.Name != "":
		push("ca_host", "ca_host", widens, opened("Run the routine CA on "+escape(n.Name), relay()))
	case o.Name != "" && n.Name != "" && o.Name != n.Name:
		push("ca_host", "ca_host", widens, opened("Move the routine CA to "+escape(n.Name), relay()))
	case o.Name != "" && n.Name != "" && secret(o.RelayKey) != secret(n.RelayKey):
		push("ca_host", "ca_host", widens, opened("Replace the relay key of the routine CA on "+escape(n.Name), relay()))
	case o.Name != "" && n.Name == "":
		push("ca_host", "ca_host", widens, "Name no machine for the routine CA, instead of "+escape(o.Name))
	}
	switch {
	case now.Expires > was.Expires:
		push("expires", "expires", widens, "Keep this policy in force until "+moment(now.Expires))
	case now.Expires < was.Expires:
		push("expires", "expires", narrows, "End this policy sooner, at "+moment(now.Expires))
	}
	single := func(field, was, now, added, replaced, removed string, c class) {
		switch {
		case was == "" && now != "":
			push(field, field, widens, opened(added, fp(now)))
		case was != "" && now != "" && secret(was) != secret(now):
			push(field, field, widens, opened(replaced, fp(now)))
		case was != "" && now == "":
			push(field, field, c, removed)
		}
	}
	single("narrowing_key", was.NarrowingKey, now.NarrowingKey, "Let the narrowing key narrow routine access",
		"Replace the narrowing key", "Remove the narrowing key, which ends the coordinator's way to narrow routine access", widens)
	add, gone = keyChanges(items(was.RevokedHostKeys), items(now.RevokedHostKeys))
	for _, l := range gone {
		push("revoked_host_keys", fp(l), widens, "Trust host key "+fp(l)+" again")
	}
	for _, l := range add {
		push("revoked_host_keys", fp(l), narrows, "Stop trusting host key "+fp(l))
	}
	single("routine_ca", was.RoutineCA, now.RoutineCA, "Let the routine CA sign routine logins", "Replace the routine CA",
		"Remove the routine CA", narrows)
	if stored && was.VendorOperated() != now.VendorOperated() {
		line := "Run the routine CA yourself, instead of the vendor"
		if now.VendorOperated() {
			line = "Let the vendor run the routine CA"
		}
		push("routine_ca_operator", "routine_ca_operator", widens, line)
	}
	hours := func(n uint64) string { return counted(int(n), "hour", "hours") } //nolint:gosec // G115: at most a year of hours
	switch w, h := was.RoutineSyncHours, now.RoutineSyncHours; {
	case w != 0 && h > w:
		push("routine_sync_hours", "routine_sync_hours", widens,
			"Let routine access last "+hours(h)+" without a sync, instead of "+hours(w))
	case w != 0 && h != 0 && h < w:
		push("routine_sync_hours", "routine_sync_hours", narrows,
			"Drop routine access after "+hours(h)+" without a sync, instead of "+hours(w))
	case w == 0 && h != 0:
		push("routine_sync_hours", "routine_sync_hours", narrows, "Drop routine access after "+hours(h)+" without a sync")
	case w != 0 && h == 0:
		push("routine_sync_hours", "routine_sync_hours", widens,
			"Let routine access no longer drop when a server misses its syncs, instead of after "+hours(w))
	}
	ws, ns := services(was), services(now)
	for _, s := range []struct{ name, whom, whose string }{{"coordinator", "your coordinator", "your coordinator's"},
		{"routine CA", "your routine CA's service", "your routine CA service's"}} {
		d := serviceShown.differ(ws[s.name], ns[s.name])
		if slices.Contains(d, "url") {
			push("services", s.name, widens, "Move "+s.whom+" to another address")
		}
		if slices.ContainsFunc(d, func(f string) bool { return f != "url" }) {
			push("services", s.name, widens, "Change how "+s.whose+" certificate is pinned")
		}
	}
	if was.Services.ConsoleURL != now.Services.ConsoleURL {
		push("services", "console", widens, "Move your console to another address")
	}
	add, gone = keyChanges(items(was.SyncKeys), items(now.SyncKeys))
	for _, l := range add {
		push("sync_keys", fp(l), widens, "Add sync key "+fp(l))
	}
	for _, l := range gone {
		if now.SyncKeys.Len() == 0 {
			push("sync_keys", fp(l), widens, "Remove sync key "+fp(l)+", which leaves no sync key, so routine access no longer drops")
		} else {
			push("sync_keys", fp(l), narrows, "Remove sync key "+fp(l))
		}
	}
}

func fromAddresses(from string) string {
	if from == "" {
		return "from any address"
	}
	items := strings.Split(from, ",")
	for i, x := range items {
		items[i] = escape(x)
		if strings.HasSuffix(x, "/0") {
			items[i] = "any address"
		}
	}
	return "from " + sentenceList(items)
}

func agentLines(was, now policydoc.Doc, push pushLine) {
	w, n := byName(was.Agents), byName(now.Agents)
	add, gone, kept := delta(w, n)
	for _, a := range add {
		var ids []string
		for d := range now.Delegations.All() {
			s := d.Value.Scope
			if canon.ListHas(s.Kinds, "cert") && (s.Agents.Len() == 0 || canon.ListHas(s.Agents, a)) {
				ids = append(ids, escape(d.Name))
			}
		}
		line := "Add agent " + escape(a) + ", signing in " + fromAddresses(n[a].From)
		switch len(ids) {
		case 0:
		case 1:
			line += ", which delegation " + ids[0] + " may sign certificates for"
		default:
			line += ", which delegations " + sentenceList(ids) + " may sign certificates for"
		}
		push("agents", escape(a), widens, opened(line, "key "+fp(n[a].Key)))
	}
	for _, a := range gone {
		push("agents", escape(a), narrows, "Remove agent "+escape(a))
	}
	for _, a := range kept {
		if secret(w[a].Key) != secret(n[a].Key) {
			push("agents", escape(a), widens, opened("Replace agent "+escape(a)+"'s key", "key "+fp(n[a].Key)))
		}
		switch {
		case w[a].From == n[a].From:
		case fromWidens(w[a].From, n[a].From):
			push("agents", escape(a), widens, "Let agent "+escape(a)+" sign in "+fromAddresses(n[a].From))
		default:
			push("agents", escape(a), narrows, "Limit agent "+escape(a)+" to signing in "+fromAddresses(n[a].From))
		}
	}
}

type servers struct {
	named, through map[string]bool
	later          bool
}

func (s *servers) ensure() {
	if s.named == nil {
		s.named, s.through = map[string]bool{}, map[string]bool{}
	}
}

func (s *servers) add(server, on string) {
	s.ensure()
	s.named[server] = true
	if on != "" {
		s.through[on] = true
	}
}

func (s *servers) addLater(on string) {
	s.ensure()
	s.later, s.through[on] = true, true
}

func (s *servers) merge(o servers) {
	s.ensure()
	maps.Copy(s.named, o.named)
	maps.Copy(s.through, o.through)
	s.later = s.later || o.later
}

func (s *servers) cover(d policydoc.Doc, on string) {
	for h := range d.Hosts.All() {
		if policydoc.MatchHost(on, h.Name, h.Value) {
			s.add(h.Name, on)
		}
	}
	if on == "*" {
		s.addLater(on)
	}
}

func (s *servers) empty() bool { return len(s.named) == 0 && !s.later }

func (s *servers) line(d policydoc.Doc) string {
	named := slices.Sorted(maps.Keys(s.named))
	if s.later && len(named) == d.Hosts.Len() {
		return "every server of the tenant"
	}
	if len(named) <= 8 {
		items := escaped(named)
		if s.later {
			items = append(items, "every server enrolled later")
		}
		return strings.Join(items, ", ")
	}
	line := strconv.Itoa(len(named)) + " servers"
	if s.later {
		line += " and every server enrolled later"
	}
	if len(s.through) == 0 {
		return line
	}
	return line + " (" + strings.Join(escaped(slices.Sorted(maps.Keys(s.through))), ", ") + ")"
}

func who(w string) string {
	if w == policydoc.OwnerWho {
		return "you"
	}
	return escape(w)
}

func whose(w string) string {
	if w == policydoc.OwnerWho {
		return "your"
	}
	return escape(w) + "'s"
}

func reachesRoot(d policydoc.Doc, host, account string) bool {
	h, _ := d.Hosts.Get(host)
	_, ok := d.WalkRoot(h, policydoc.DocumentSeeds(h))[account]
	return ok
}

func rootLine(d policydoc.Doc, named []string, account func(host string) (string, bool)) string {
	var reached servers
	for _, h := range named {
		if a, ok := account(h); ok && reachesRoot(d, h, a) {
			reached.add(h, "")
		}
	}
	if reached.empty() {
		return ""
	}
	return ", which reaches root on " + reached.line(d)
}

func hostLines(was, now policydoc.Doc, push pushLine) {
	w, n := byName(was.Hosts), byName(now.Hosts)
	add, gone, kept := delta(w, n)
	for _, name := range add {
		h := n[name]
		line := "Add server " + escape(name)
		if v := slices.Concat(items(h.Names), items(h.Addrs)); len(v) > 0 {
			line += ", answering to " + sentenceList(escaped(v))
		}
		if h.Target != "" {
			line += ", reached as " + escape(h.Target)
		}
		if h.RootAccount != "" {
			line += ", with root through " + escape(h.RootAccount)
		}
		if h.Tags.Len() > 0 {
			line += ", tagged " + sentenceList(escaped(items(h.Tags)))
		}
		push("hosts", escape(name), widens, line+reaching(now, name, h, nil).gives())
	}
	for _, name := range gone {
		push("hosts", escape(name), narrows, "Remove server "+escape(name))
	}
	gained := func(was, now []string) []string {
		out := slices.DeleteFunc(slices.Clone(now), func(x string) bool { return slices.Contains(was, x) })
		slices.Sort(out)
		return escaped(slices.Compact(out))
	}
	for _, name := range kept {
		o, h := w[name], n[name]
		before, after := reaching(now, name, o, nil), reaching(now, name, h, nil)
		if t := gained(items(o.Tags), items(h.Tags)); len(t) > 0 {
			gives, c := reaching(now, name, h, &before).gives(), widens
			if gives == "" {
				gives, c = ", which no grant or delegation names", neutral
			}
			push("hosts", escape(name), c, "Tag server "+escape(name)+" "+sentenceList(t)+gives)
		}
		if t := gained(items(h.Tags), items(o.Tags)); len(t) > 0 {
			takes, c := reaching(now, name, o, &after).takes(), narrows
			if takes == "" {
				takes, c = ", which no grant or delegation names", neutral
			}
			push("hosts", escape(name), c, "Untag server "+escape(name)+" "+sentenceList(t)+takes)
		}
		ov, nv := slices.Concat(items(o.Names), items(o.Addrs)), slices.Concat(items(h.Names), items(h.Addrs))
		if v := gained(ov, nv); len(v) > 0 {
			push("hosts", escape(name), widens, "Let server "+escape(name)+" answer to "+sentenceList(v))
		}
		if v := gained(nv, ov); len(v) > 0 {
			push("hosts", escape(name), narrows, "Stop server "+escape(name)+" answering to "+sentenceList(v))
		}
		if o.Port != h.Port || o.Target != h.Target || o.RootAccount != h.RootAccount || o.Strict != h.Strict || o.Sudo != h.Sudo {
			push("hosts", escape(name), widens, "Reach server "+escape(name)+" "+reachedAs(h))
		}
	}
}

func reachedAs(h policydoc.Host) string {
	line := "by no ssh destination"
	if h.Target != "" {
		line = "as " + escape(h.Target)
	}
	line += " on port " + strconv.FormatUint(port(h), 10)
	if h.RootAccount != "" {
		line += ", with root through " + escape(h.RootAccount)
	} else {
		line += ", with root logging in directly"
	}
	if h.Strict {
		line += ", checking its host key strictly"
	} else {
		line += ", without strict host key checking"
	}
	if h.Sudo {
		return line + ", running commands through sudo"
	}
	return line + ", running commands without sudo"
}

type hostReach struct {
	grants      [][2]string
	delegations []string
}

func reaching(d policydoc.Doc, name string, h policydoc.Host, without *hostReach) hostReach {
	var r hostReach
	for _, g := range d.Grants.All() {
		k := [2]string{g.Who, g.As}
		if policydoc.MatchHost(g.On, name, h) && !slices.Contains(r.grants, k) && (without == nil || !slices.Contains(without.grants, k)) {
			r.grants = append(r.grants, k)
		}
	}
	for e := range d.Delegations.All() {
		covers := slices.ContainsFunc(items(e.Value.Scope.Hosts), func(on string) bool { return policydoc.MatchHost(on, name, h) })
		if covers && (without == nil || !slices.Contains(without.delegations, e.Name)) {
			r.delegations = append(r.delegations, e.Name)
		}
	}
	slices.SortFunc(r.grants, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	return r
}

func (r hostReach) gives() string { return r.tell(", which gives ", who, " may sign for") }

func (r hostReach) takes() string { return r.tell(", which takes ", whose, " may no longer sign for") }

func (r hostReach) tell(verb string, by func(string) string, sign string) string {
	var line string
	if len(r.grants) > 0 {
		g := make([]string, len(r.grants))
		for i, k := range r.grants {
			g[i] = by(k[0]) + " access as " + escape(k[1])
		}
		line = verb + sentenceList(g)
	}
	if len(r.delegations) == 0 {
		return line
	}
	lead := ", which "
	if line != "" {
		lead = ", and which "
	}
	which := "delegation "
	if len(r.delegations) > 1 {
		which = "delegations "
	}
	return line + lead + which + sentenceList(escaped(r.delegations)) + sign
}
