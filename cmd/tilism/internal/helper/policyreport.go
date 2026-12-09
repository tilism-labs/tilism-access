package helper

import (
	"bytes"
	"cmp"
	"encoding/pem"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/texts"
)

const (
	pkAdminKeys = iota
	pkRecoveryKeys
	pkThreshold
	pkReadKeys
	pkBreakGlass
	pkRevokedHostKeys
	pkOwnerGrants
	pkRoutineCA
	pkCoordinatorKeys
	pkAgents
	pkRoles
	pkGrants
	pkHosts
	pkDelegations
	pkServices
)

var policyNouns = []string{"the admin keys", "the recovery keys", "the admin threshold", "the read keys and seal keys",
	"the break-glass keys", "the revoked host keys", "which servers the owner's grants cover", "the routine CA",
	"the narrowing key and the sync keys", "the agents", "the roles", "the grants", "the hosts", "the delegations",
	"the services"}

func policyNamesAdded(k int) bool {
	switch k {
	case pkAdminKeys, pkReadKeys, pkBreakGlass, pkRevokedHostKeys, pkRoutineCA, pkAgents, pkDelegations:
		return true
	}
	return false
}

type agentKey struct {
	Name string `json:"name"`
	Line string `json:"line"`
}

func policyReport(was *policydoc.Doc, now policydoc.Doc) (*report, []agentKey) {
	r := &report{nouns: policyNouns, namesAdded: policyNamesAdded}
	if was != nil && was.VendorOperated() != now.VendorOperated() {
		r.push(pkRoutineCA, changed, "routine CA operator", "from "+operator(*was)+" to "+operator(now))
	}
	o := policydoc.Doc{}
	var held []string
	if was != nil {
		o, held = *was, items(was.RevokedHostKeys)
	}
	add, gone := keyChanges(held, items(now.RevokedHostKeys))
	for _, l := range add {
		r.push(pkRevokedHostKeys, added, "revoked host key", keyText(l))
		if was != nil {
			r.nameKey(pkRevokedHostKeys, added, "revoked host key", l)
		}
	}
	for _, l := range gone {
		r.push(pkRevokedHostKeys, removed, "revoked host key", keyText(l))
		r.tell(pkRevokedHostKeys, removed, "It stops revoking host key "+fp(l))
	}
	reportKeys(r, o, now)
	for _, m := range ownerMoves(o, now) {
		r.push(pkOwnerGrants, changed, "owner grants", m)
	}
	agents := reportAgents(r, o, now)
	pushNamed(r, pkRoles, "role", roleTitles(o), roleTitles(now), roleShown)
	flagRootGroups(r, now)
	reportGrants(r, o, now)
	pushNamed(r, pkHosts, "host", byName(o.Hosts), byName(now.Hosts), hostShown)
	reportDelegations(r, o, now)
	pushNamed(r, pkServices, "service", services(o), services(now), serviceShown)
	if o.Services.ConsoleURL != now.Services.ConsoleURL {
		was, now := o.Services.ConsoleURL, now.Services.ConsoleURL
		s := shown[string]{escape, func(a, b string) []string { return differing(diff{"url", a != b}) }}
		pushSingle(r, pkServices, "console URL", was, was != "", now, now != "", s)
		needs := "."
		if len(o.RecoveryKeys()) > 0 {
			needs = ", which needs a recovery key's signature."
		}
		r.tell(pkServices, changed, warned("The console moves from "+optional(was)+" to "+optional(now)+needs, now))
	}
	r.sort()
	return r, agents
}

func operator(d policydoc.Doc) string { return vendor(d.VendorOperated()) }

func optional(s string) string {
	if s == "" {
		return "none"
	}
	return escape(s)
}

func flag(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func warned(sentence, now string) string {
	if now != "" {
		return sentence + " Passkeys work only at the address where they were made, so every passkey must be added again " +
			"at the new address. If you sign in with Google, GitHub or Apple, that sign-in works at the new address only " +
			"once your coordination service has registered it with them."
	}
	return sentence + " Your account no longer names a Console, so every session in the Console ends. Passkeys work " +
		"only at the address where they were made, so every passkey must be added again once your account names a " +
		"Console again."
}

func keyChanges(was, now []string) (add, gone []string) {
	w, n := bySecret(was, sameLine), bySecret(now, sameLine)
	a, g, _ := delta(w, n)
	for _, s := range a {
		add = append(add, n[s])
	}
	for _, s := range g {
		gone = append(gone, w[s])
	}
	return add, gone
}

var keyShown = shown[string]{keyText, func(a, b string) []string { return differing(diff{"key", secret(a) != secret(b)}) }}

var adminShown = shown[policydoc.AdminKey]{
	func(a policydoc.AdminKey) string {
		return fieldsText("key", keyText(a.Key), "label", escape(a.Label), "kind", escape(a.Kind))
	},
	func(was, now policydoc.AdminKey) []string {
		recovery := was.Kind == policydoc.KindRecovery || now.Kind == policydoc.KindRecovery
		return differing(diff{"key", wire(was.Key) != wire(now.Key)}, diff{"label", was.Label != now.Label},
			diff{"kind", !recovery && was.Kind != now.Kind})
	},
}

var readShown = shown[policydoc.ReadKey]{
	func(r policydoc.ReadKey) string {
		seal := "none"
		if r.SealKey != "" {
			seal = sealFingerprint(r.SealKey)
		}
		return fieldsText("key", keyText(r.Key), "device", escape(r.Device), "seal key", seal)
	},
	func(was, now policydoc.ReadKey) []string {
		return differing(diff{"key", secret(was.Key) != secret(now.Key)}, diff{"device", was.Device != now.Device},
			diff{"seal key", sealPoint(was) != sealPoint(now)})
	},
}

func adminLine(a policydoc.AdminKey) string { return a.Key }
func readLine(r policydoc.ReadKey) string   { return r.Key }

func sealPoint(r policydoc.ReadKey) string {
	if r.SealKey == "" {
		return ""
	}
	return sealFingerprint(r.SealKey)
}

func pushKeys[T any](r *report, k int, label string, was, now []T, key func(T) string, apart func(T) bool, s shown[T]) {
	w, n := bySecret(was, key), bySecret(now, key)
	add, gone, kept := delta(w, n)
	for _, id := range add {
		if !apart(n[id]) {
			r.pushKey(k, added, label, key(n[id]), s.show(n[id]))
		}
	}
	for _, id := range gone {
		if !apart(w[id]) {
			r.push(k, removed, label, s.show(w[id]))
		}
	}
	for _, id := range kept {
		if v := s.nowDiffering(w[id], n[id]); v != "" {
			r.push(k, changed, label, v)
			if slices.Contains(s.differ(w[id], n[id]), "seal key") {
				r.note(k, added, label+" "+fp(key(n[id]))+" (its seal key changes)")
			}
		}
	}
}

func reportKeys(r *report, was, now policydoc.Doc) {
	pushKeys(r, pkAdminKeys, "admin key", items(was.AdminKeys), items(now.AdminKeys), adminLine,
		func(a policydoc.AdminKey) bool { return a.Kind == policydoc.KindRecovery }, adminShown)
	pushRecovery(r, pkRecoveryKeys, was.RecoveryKeys(), now.RecoveryKeys())
	pushNumber(r, pkThreshold, "admin threshold", was.AdminThreshold, now.AdminThreshold)
	pushKeys(r, pkReadKeys, "read key", items(was.ReadKeys), items(now.ReadKeys),
		readLine, func(policydoc.ReadKey) bool { return false }, readShown)
	pushIdentities(r, pkBreakGlass, "break-glass key", items(was.BreakGlass), items(now.BreakGlass))
	pushSingle(r, pkRoutineCA, "routine CA key", was.RoutineCA, was.RoutineCA != "", now.RoutineCA, now.RoutineCA != "", keyShown)
	r.nameKeyChanges(pkRoutineCA, "routine CA key", nonEmpty(was.RoutineCA), nonEmpty(now.RoutineCA))
	caHost := shown[policydoc.CAHost]{
		func(h policydoc.CAHost) string {
			return fieldsText("name", escape(h.Name), "relay key", keyText(h.RelayKey))
		},
		func(a, b policydoc.CAHost) []string {
			return differing(diff{"name", a.Name != b.Name}, diff{"relay key", secret(a.RelayKey) != secret(b.RelayKey)})
		},
	}
	pushSingle(r, pkRoutineCA, "CA host", was.CAHost, was.CAHost.Name != "", now.CAHost, now.CAHost.Name != "", caHost)
	pushSingle(r, pkCoordinatorKeys, "narrowing key", was.NarrowingKey, was.NarrowingKey != "", now.NarrowingKey,
		now.NarrowingKey != "", keyShown)
	pushIdentities(r, pkCoordinatorKeys, "sync key", items(was.SyncKeys), items(now.SyncKeys))
	pushNumber(r, pkCoordinatorKeys, "sync hours", was.RoutineSyncHours, now.RoutineSyncHours)
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func pushIdentities(r *report, k int, label string, was, now []string) {
	add, gone := keyChanges(was, now)
	for _, l := range add {
		r.pushKey(k, added, label, l, keyText(l))
	}
	for _, l := range gone {
		r.pushKey(k, removed, label, l, keyText(l))
	}
}

func ownerMoves(was, now policydoc.Doc) []string {
	var common, fresh []string
	for h := range now.Hosts.All() {
		if _, ok := was.Hosts.Get(h.Name); ok {
			common = append(common, h.Name)
		} else {
			fresh = append(fresh, h.Name)
		}
	}
	before, after, added := ownerCover(was, common), ownerCover(now, common), ownerCover(now, fresh)
	accounts := slices.Sorted(maps.Keys(before))
	accounts = append(accounts, slices.Collect(maps.Keys(after))...)
	accounts = append(accounts, slices.Collect(maps.Keys(added))...)
	slices.Sort(accounts)
	var out []string
	for _, a := range slices.Compact(accounts) {
		pick := func(hosts []string, in, out map[string]map[string]bool) (got []string) {
			for _, h := range hosts {
				if in[a][h] && !out[a][h] {
					got = append(got, h)
				}
			}
			return got
		}
		parts := []string{"account", escape(a)}
		for _, c := range []struct {
			label string
			hosts []string
		}{{"now covers", pick(common, after, before)}, {"no longer covers", pick(common, before, after)},
			{"covers the new servers", pick(fresh, added, nil)}} {
			if len(c.hosts) > 0 {
				parts = append(parts, c.label, strings.Join(escaped(c.hosts), ", "))
			}
		}
		if len(parts) > 2 {
			out = append(out, fieldsText(parts...))
		}
	}
	return out
}

func ownerCover(d policydoc.Doc, hosts []string) map[string]map[string]bool {
	cover := map[string]map[string]bool{}
	for _, g := range d.Grants.All() {
		if g.Kind() != policydoc.OwnerGrant {
			continue
		}
		if cover[g.As] == nil {
			cover[g.As] = map[string]bool{}
		}
		for _, h := range hosts {
			if e, ok := d.Hosts.Get(h); ok && policydoc.MatchHost(g.On, h, e) {
				cover[g.As][h] = true
			}
		}
	}
	return cover
}

func reportAgents(r *report, was, now policydoc.Doc) []agentKey {
	w, n := byName(was.Agents), byName(now.Agents)
	add, _, kept := delta(w, n)
	var keys []agentKey
	arrivals := map[string]bool{}
	for _, a := range add {
		arrivals[a] = false
	}
	for _, a := range kept {
		if secret(w[a].Key) != secret(n[a].Key) {
			arrivals[a] = true
		}
	}
	for _, a := range slices.Sorted(maps.Keys(arrivals)) {
		r.tell(pkAgents, added, arrival(now, a, arrivals[a]))
		keys = append(keys, agentKey{a, n[a].Key})
	}
	for _, a := range kept {
		if fromWidens(w[a].From, n[a].From) {
			r.note(pkAgents, changed, "agent "+escape(a)+" (from, now "+addresses(n[a].From)+")")
		}
	}
	pushNamed(r, pkAgents, "agent", w, n, shown[policydoc.Agent]{
		func(a policydoc.Agent) string { return fieldsText("key", keyText(a.Key), "from", addresses(a.From)) },
		func(a, b policydoc.Agent) []string {
			return differing(diff{"key", secret(a.Key) != secret(b.Key)}, diff{"from", a.From != b.From})
		},
	})
	return keys
}

func addresses(from string) string {
	if from == "" {
		return "any address"
	}
	return escape(from)
}

func fromWidens(was, now string) bool {
	if was == "" || now == "" {
		return was != ""
	}
	old := strings.Split(was, ",")
	return slices.ContainsFunc(strings.Split(now, ","), func(s string) bool { return !slices.Contains(old, s) })
}

func arrival(d policydoc.Doc, name string, replaces bool) string {
	type roleOn struct{ as, kind string }
	on := map[roleOn][]string{}
	for _, g := range d.Grants.All() {
		if g.Who != name {
			continue
		}
		k := roleOn{as: g.As}
		switch g.Kind() {
		case policydoc.ApprovalGrant:
			k.kind = " (approval required)"
		case policydoc.EnvelopeGrant:
			k.kind = " (envelope)"
		case policydoc.OwnerGrant, policydoc.RoutineGrant:
		}
		if !slices.Contains(on[k], g.On) {
			on[k] = append(on[k], g.On)
		}
	}
	keys := slices.SortedFunc(maps.Keys(on), func(a, b roleOn) int { return cmp.Or(cmp.Compare(a.as, b.as), cmp.Compare(a.kind, b.kind)) })
	targets := func(k roleOn) string {
		t := slices.Sorted(slices.Values(on[k]))
		for i, x := range t {
			t[i] = target(x)
		}
		return sentenceList(t)
	}
	agent, _ := d.Agents.Get(name)
	key := fp(agent.Key)
	if !replaces && len(keys) == 1 && keys[0].kind == "" {
		return strings.NewReplacer("{agent}", escape(name), "{key}", key, "{role}", escape(keys[0].as),
			"{targets}", targets(keys[0])).Replace(agentAdds)
	}
	access := "with no grants of its own"
	if len(keys) > 0 {
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = "to role " + escape(k.as) + " on " + targets(k) + k.kind
		}
		access = strings.Join(parts, " and ")
	}
	if replaces {
		return "It gives agent " + escape(name) + " a new key, " + key + ", " + access + "."
	}
	return "It adds agent " + escape(name) + ", key " + key + ", " + access + "."
}

var agentAdds = func() string {
	t, err := texts.Templates()
	if err != nil || t["agent-adds"] == "" {
		panic("helper: pkg/texts has no agent-adds")
	}
	return t["agent-adds"]
}()

func target(on string) string {
	switch {
	case on == "*":
		return "every server"
	case strings.HasPrefix(on, "tag:"):
		return escape(on)
	}
	return "host " + escape(on)
}

func roleTitles(d policydoc.Doc) map[string]policydoc.Role {
	m := byName(d.Roles)
	for h := range d.Hosts.All() {
		for r := range h.Value.Roles.All() {
			m[r.Name+" on host "+h.Name] = r.Value
		}
	}
	return m
}

var roleShown = shown[policydoc.Role]{
	func(r policydoc.Role) string {
		sudoAs := "none"
		if r.SudoAs.Len() > 0 {
			var parts []string
			for u := range r.SudoAs.All() {
				parts = append(parts, escape(u.Name)+" may run "+sudoCommands(items(u.Value)))
			}
			sudoAs = strings.Join(parts, ", ")
		}
		return fieldsText("account", escape(r.Account), "groups", listOr(escaped(items(r.Groups)), "none"),
			"sudo", sudoCommands(items(r.Sudo)), "sudo as", sudoAs)
	},
	func(a, b policydoc.Role) []string {
		sameAs := a.SudoAs.Len() == b.SudoAs.Len()
		for u := range a.SudoAs.All() {
			other, ok := b.SudoAs.Get(u.Name)
			sameAs = sameAs && ok && slices.Equal(items(u.Value), items(other))
		}
		return differing(diff{"account", a.Account != b.Account},
			diff{"groups", !slices.Equal(items(a.Groups), items(b.Groups))},
			diff{"sudo", !slices.Equal(items(a.Sudo), items(b.Sudo))}, diff{"sudo as", !sameAs})
	},
}

func sudoCommands(cmds []string) string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = quoteText(c)
		if !strings.Contains(c, " ") {
			out[i] += " with no arguments"
		}
	}
	return listOr(out, "none")
}

func forcedCommands(cmds []string) string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = quoteText(c)
	}
	return listOr(out, "none")
}

// flagRootGroups flags each role that a routine grant gives out with a group that reaches root, while the vendor runs
// the routine CA, which a host refuses.
func flagRootGroups(r *report, d policydoc.Doc) {
	if !d.VendorOperated() {
		return
	}
	granted := map[string]bool{}
	for _, g := range d.Grants.All() {
		granted[g.As] = granted[g.As] || g.Kind() == policydoc.RoutineGrant
	}
	check := func(name, title string, role policydoc.Role) {
		reaching := slices.DeleteFunc(items(role.Groups), func(g string) bool { return !rootgroups.Reaches(rootgroups.Unknown, g) })
		if len(reaching) == 0 || !granted[name] {
			return
		}
		r.push(pkRoles, flagged, "root-reaching role", escape(title)+" is in the groups "+strings.Join(escaped(reaching), ", ")+
			", which reach root, and a routine grant gives it out while the vendor runs the routine CA, so a host refuses its grants")
		r.note(pkRoles, flagged, "the role "+escape(title))
	}
	for e := range d.Roles.All() {
		check(e.Name, e.Name, e.Value)
	}
	for h := range d.Hosts.All() {
		for e := range h.Value.Roles.All() {
			check(e.Name, e.Name+" on host "+h.Name, e.Value)
		}
	}
}

type grantContent struct {
	who, as, on       string
	ttl               uint64
	command, approval string
	max               uint64
	envelope          bool
	commands          string
}

func contentOf(g policydoc.Grant) grantContent {
	return grantContent{g.Who, g.As, g.On, g.TTL, g.Command, g.Approval, g.Max, g.Envelope, strings.Join(items(g.Commands), "\x00")}
}

func (a grantContent) compare(b grantContent) int {
	return cmp.Or(cmp.Compare(a.who, b.who), cmp.Compare(a.as, b.as), cmp.Compare(a.on, b.on), cmp.Compare(a.ttl, b.ttl),
		cmp.Compare(a.command, b.command), cmp.Compare(a.approval, b.approval), cmp.Compare(a.max, b.max),
		cmp.Compare(flag(a.envelope), flag(b.envelope)), cmp.Compare(a.commands, b.commands))
}

func grantText(g policydoc.Grant) string {
	parts := []string{"who", escape(g.Who), "as", escape(g.As), "on", target(g.On)}
	if g.TTL != 0 {
		parts = append(parts, "lifetime in seconds", strconv.FormatUint(g.TTL, 10))
	}
	if g.Command != "" {
		parts = append(parts, "command", quoteText(g.Command))
	}
	if g.Approval != "" {
		parts = append(parts, "approval", escape(g.Approval))
	}
	if g.Max != 0 {
		parts = append(parts, "most seconds", strconv.FormatUint(g.Max, 10))
	}
	if g.Envelope {
		parts = append(parts, "envelope", "yes")
	}
	if g.Commands.Len() > 0 {
		parts = append(parts, "commands", forcedCommands(items(g.Commands)))
	}
	return fieldsText(parts...)
}

func reportGrants(r *report, was, now policydoc.Doc) {
	of := func(d policydoc.Doc) map[grantContent]policydoc.Grant {
		m := map[grantContent]policydoc.Grant{}
		for _, g := range d.Grants.All() {
			m[contentOf(g)] = g
		}
		return m
	}
	w, n := of(was), of(now)
	for a, m := range []map[grantContent]policydoc.Grant{n, w} {
		other := []map[grantContent]policydoc.Grant{w, n}[a]
		for _, c := range slices.SortedFunc(maps.Keys(m), grantContent.compare) {
			if _, ok := other[c]; !ok {
				r.push(pkGrants, action(a), "grant", grantText(m[c]))
			}
		}
	}
}

var hostShown = shown[policydoc.Host]{
	func(h policydoc.Host) string {
		return fieldsText("names", listOr(escaped(items(h.Names)), "none"), "addresses", listOr(escaped(items(h.Addrs)), "none"),
			"port", strconv.FormatUint(port(h), 10), "tags", listOr(escaped(items(h.Tags)), "none"), "target", optional(h.Target),
			"root account", optional(h.RootAccount), "strict", flag(h.Strict), "sudo", flag(h.Sudo))
	},
	func(a, b policydoc.Host) []string {
		return differing(diff{"names", !slices.Equal(items(a.Names), items(b.Names))},
			diff{"addresses", !slices.Equal(items(a.Addrs), items(b.Addrs))}, diff{"port", a.Port != b.Port},
			diff{"tags", !slices.Equal(items(a.Tags), items(b.Tags))}, diff{"target", a.Target != b.Target},
			diff{"root account", a.RootAccount != b.RootAccount}, diff{"strict", a.Strict != b.Strict},
			diff{"sudo", a.Sudo != b.Sudo})
	},
}

func port(h policydoc.Host) uint64 { return cmp.Or(h.Port, 22) }

type service struct{ url, pin, root string }

func services(d policydoc.Doc) map[string]service {
	s, m := d.Services, map[string]service{}
	for name, v := range map[string]service{"coordinator": {s.CoordinatorURL, s.CoordinatorPin, s.CoordinatorRoot},
		"routine CA": {s.CAURL, s.CAPin, s.CARoot}} {
		if v != (service{}) {
			m[name] = v
		}
	}
	return m
}

var serviceShown = shown[service]{
	func(s service) string {
		root := "none"
		if s.root != "" {
			root = "present"
		}
		return fieldsText("url", optional(s.url), "pin", optional(s.pin), "root", root)
	},
	func(a, b service) []string {
		return differing(diff{"url", a.url != b.url}, diff{"pin", a.pin != b.pin},
			diff{"root", !bytes.Equal(certificate(a.root), certificate(b.root))})
	},
}

func certificate(root string) []byte {
	if b, _ := pem.Decode([]byte(root)); b != nil {
		return b.Bytes
	}
	return nil
}
