package helper

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const ownerRoom = 1_200

func (c *call) carry(r *publishReq, was *policydoc.Doc, pr *pair, rs *rest) (*carriedShown, error) {
	now := pr.doc
	// No clock: the helper does not judge expiry, so a skew between its clock and the tool's refuses no honest pair.
	in := bundle.CarryInput{Change: policydoc.CarryFor(*was, now)}
	if len(in.Change.Dropped) == 0 {
		return nil, refuse(toSignAnswer, "the request carries dropped keys' records, and the policy drops no key that signs them")
	}
	pairs := make([]bundle.Revocation, len(r.owners))
	for i, m := range r.owners {
		d, err := bundle.ParseDraft(bundle.KindRevokeOwner, m.message)
		if err != nil {
			return nil, refuse(toSignAnswer, "record pair %d is refused: %v", i+1, err)
		}
		pairs[i], _ = d.DraftRevocation()
	}
	for i, e := range r.entries {
		lines, err := c.verifiedList(roleKeys(e.rev.Role, *was, now), e.namespace, e.record, e.sigs, 0)
		if err != nil {
			return nil, refuse(toSignAnswer, "a signature of dropped key's record %d is not accepted: %v", i+1, err)
		}
		keys := make([]ssh.PublicKey, len(lines))
		for j, l := range lines {
			keys[j] = parsedKey(l)
		}
		raw := e.record
		in.Records = append(in.Records, bundle.Stored{ID: bundle.RecordID(raw), Namespace: e.namespace, Signers: keys,
			Load: func() ([]byte, error) { return raw, nil }})
	}
	var err error
	if in.Servers, err = c.carryServers(*was, now, rs.bundles); err != nil {
		return nil, err
	}
	if err := bundle.CheckCarry(in, pairs); err != nil {
		return nil, refuse(toSignAnswer, "the dropped keys' records are refused: %v", err)
	}
	plan, err := bundle.PlanCarry(in)
	if err != nil {
		return nil, refuse(toSignAnswer, "the dropped keys' records are refused: %v", err)
	}
	d := &carrier{in: in, plan: plan, was: was, now: c.Now, pos: map[string]int{}}
	if n := len(pairs); n > 0 && bundle.CheckCarry(in, []bundle.Revocation{pairs[n-1], pairs[n-1]}) != nil {
		d.agents, pairs = agentsOf(*was, pairs[n-1]), pairs[:n-1]
	}
	d.pairs = pairs
	for i, e := range r.entries {
		d.recs = append(d.recs, held{in.Records[i].ID, e.rev})
		d.pos[in.Records[i].ID] = i
	}
	d.signers = make([][]ssh.PublicKey, len(in.Records))
	for i, s := range in.Records {
		d.signers[i] = s.Signers
	}
	return d.describe(), nil
}

func roleKeys(role string, docs ...policydoc.Doc) []string {
	var out []string
	add := func(l string) {
		if !slices.ContainsFunc(out, func(o string) bool { return names.SameKey(o, l) }) {
			out = append(out, l)
		}
	}
	for _, d := range docs {
		switch {
		case role == "owner":
			for _, a := range d.AdminKeys.All() {
				add(a.Key)
			}
		case role == "agent":
			for _, k := range d.ReadKeys.All() {
				add(k.Key)
			}
		case role == "narrowing" && d.NarrowingKey != "":
			add(d.NarrowingKey)
		case strings.HasPrefix(role, "delegated:"):
			for e := range d.Delegations.All() {
				if slices.Contains(items(e.Value.Scope.Kinds), "cert") {
					for _, k := range e.Value.Keys.All() {
						add(k)
					}
				}
			}
		}
	}
	return out
}

func (c *call) carryServers(was, now policydoc.Doc, bundles []bundleShown) ([]bundle.CarryServer, error) {
	inHead, inNext := byName(was.Hosts), byName(now.Hosts)
	all := slices.Sorted(func(yield func(string) bool) {
		for n := range inHead {
			yield(n)
		}
		for n := range inNext {
			if _, ok := inHead[n]; !ok {
				yield(n)
			}
		}
	})
	out := make([]bundle.CarryServer, 0, len(all))
	for _, name := range all {
		s := bundle.CarryServer{Name: name}
		_, s.InHead = inHead[name]
		_, s.InNext = inNext[name]
		if b, ok := c.Bases[name]; ok && s.InHead {
			g, err := storedGrants(b, bundle.Grants{Tenant: was.Tenant, Server: name})
			if err != nil {
				return nil, refuse(toSignAnswer, "the base of %s is refused: %v", quoted(name), err)
			}
			s.Head = &g
		}
		if s.InNext {
			s.Next = s.Head
			if i := slices.IndexFunc(bundles, func(b bundleShown) bool { return b.g.Server == name }); i >= 0 {
				s.Next, s.Bundled = &bundles[i].g, true
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func agentsOf(was policydoc.Doc, p bundle.Revocation) []string {
	var out []string
	for e := range was.Agents.All() {
		for _, t := range p.Add.All() {
			if t.Key != "" && sameSecret(t.Key, parsedKey(e.Value.Key)) && !slices.Contains(out, e.Name) {
				out = append(out, e.Name)
			}
		}
	}
	return out
}

type carrier struct {
	in      bundle.CarryInput
	plan    bundle.Plan
	was     *policydoc.Doc
	now     int64
	recs    []held
	signers [][]ssh.PublicKey
	pos     map[string]int
	pairs   []bundle.Revocation
	agents  []string
	nm      namer
}

type item struct {
	rec                        *bundle.DroppedRecord
	at                         int
	v                          bundle.Verdict
	kept, lapses               []string
	tenantKept, later, expired bool
}

func (it item) isKept() bool    { return it.tenantKept || len(it.kept) > 0 }
func (it item) acted() bool     { return len(it.v.ActedOn) > 0 }
func (it item) givesBack() bool { return it.acted() && (len(it.lapses) > 0 || it.later) }
func (it item) staysLater() bool {
	return it.rec.Scope == names.ScopeTenant && !it.later && (it.tenantKept || it.acted())
}

func (d *carrier) keptBy(match func(bundle.Revocation) bool) (tenant bool, servers []string) {
	for _, p := range d.pairs {
		if !match(p) {
			continue
		}
		if s, ok := strings.CutPrefix(p.Scope, names.ScopeServerPrefix); ok {
			servers = append(servers, s)
		} else {
			tenant = true
		}
	}
	return tenant, servers
}

func (d *carrier) item(rec *bundle.DroppedRecord, at int, v bundle.Verdict, match func(bundle.Revocation) bool) item {
	tenant := rec.Scope == names.ScopeTenant
	keptTenant, keptOn := d.keptBy(match)
	it := item{rec: rec, at: at, v: v, tenantKept: tenant && keptTenant && v.Carried && rec.CoversScope(v.CarryOn)}
	if it.tenantKept {
		it.kept = v.CarryOn
	} else {
		for _, s := range v.CarryOn {
			if slices.Contains(keptOn, s) {
				it.kept = append(it.kept, s)
			}
		}
		it.lapses = without(v.LapsesOn, it.kept)
	}
	it.later = tenant && it.acted() && !it.tenantKept && v.LapsesSomewhere
	return it
}

type entryItem struct {
	t bundle.Target
	item
}

// counts is whether t still counts by the helper's clock: before its not_after and 7 days of grace. The description
// says this; the check does not read it.
func (d *carrier) counts(t bundle.Target) bool {
	return t.NotAfter <= 0 || d.now <= t.NotAfter+7*24*3600
}

func (d *carrier) entries(rec *bundle.DroppedRecord) []entryItem {
	var out []entryItem
	for i, v := range rec.Entries {
		it := d.item(rec, i, v.Verdict, func(p bundle.Revocation) bool { return slices.Contains(items(p.Add), v.Target) })
		it.expired = !d.counts(v.Target)
		if !it.expired || it.isKept() {
			out = append(out, entryItem{v.Target, it})
		}
	}
	return out
}

type retireItem struct {
	id     string
	target *held
	item
}

func (d *carrier) retires(rec *bundle.DroppedRecord) []retireItem {
	out := make([]retireItem, len(rec.Retires))
	for i, v := range rec.Retires {
		r := retireItem{id: v.Target}
		if at, ok := d.pos[v.Target]; ok {
			r.target = &d.recs[at]
		}
		r.item = d.item(rec, i, v.Verdict, func(p bundle.Revocation) bool { return slices.Contains(items(p.Retire), v.Target) })
		out[i] = r
	}
	return out
}

func (d *carrier) inOrder() []*bundle.DroppedRecord {
	out := make([]*bundle.DroppedRecord, len(d.plan.Records))
	for i := range d.plan.Records {
		out[i] = &d.plan.Records[i]
	}
	slices.SortFunc(out, func(a, b *bundle.DroppedRecord) int { return cmp.Compare(d.pos[a.ID], d.pos[b.ID]) })
	return out
}

func (d *carrier) droppedSigners(i int) []int {
	var out []int
	for j, k := range d.in.Change.Dropped {
		if k.Role == d.recs[i].rev.Role && slices.ContainsFunc(d.signers[i], func(s ssh.PublicKey) bool {
			return string(s.Marshal()) == string(k.Key.Marshal())
		}) {
			out = append(out, j)
		}
	}
	return out
}

type tally struct {
	count   int
	entries map[bundle.Target]bool
	servers []string
	later   bool
	keys    []int
	below   bool
}

func (d *carrier) describe() *carriedShown {
	if len(d.in.Records) == 0 {
		return &carriedShown{change: []string{noRecords}, details: d.keptRow(nil)}
	}
	recs := make([]bundle.Revocation, len(d.recs))
	for i, h := range d.recs {
		recs[i] = h.rev
	}
	d.nm = newNamer(d.was, recs)
	records := d.inOrder()
	ends := d.endings(records)
	t := &tally{entries: map[bundle.Target]bool{}}
	counts := make([][2]int, len(d.in.Change.Dropped))
	var givings [][2]string
	var change []string
	var details []detail
	for _, rec := range records {
		entries, retires := d.entries(rec), d.retires(rec)
		at := d.pos[rec.ID]
		signer := d.droppedSigners(at)
		count := func(it item, lapses bool) {
			switch {
			case len(signer) == 0:
			case it.isKept() && !lapses:
				counts[signer[0]][0]++
			default:
				counts[signer[0]][1]++
			}
		}
		for _, e := range entries {
			g := d.headlinesOf(e, at, t)
			givings = append(givings, g...)
			count(e.item, len(g) > 0)
		}
		for _, r := range retires {
			count(r.item, r.givesBack())
		}
		change = append(change, d.listing(rec, entries, retires, ends))
		details = append(details, detail{"dropped key's record " + escape(rec.ID), map[bundle.CarryCase]string{
			bundle.CaseNoSigner: "case 1, ", bundle.CaseBelowNeed: "case 2, "}[rec.Case] +
			counted(len(entries), "entry", "entries") + ", " + counted(len(retires), "retire", "retires")})
	}
	var lines []dropLine
	if t.count > groupedEnds {
		judged, unjudged := d.judgedServers()
		only := " revocations that only "
		if t.below {
			only = " revocations that "
		}
		slices.Sort(t.servers)
		line := strconv.Itoa(t.count) + only + d.signersLine(t.keys) + " signed stop when this takes effect, giving back " +
			"access that " + strconv.Itoa(len(t.entries)) + " revocation entries took away on " +
			serverReach{named: slices.Compact(t.servers), later: t.later, judged: judged, unjudged: unjudged, scoped: true}.text() + "."
		lines = append(lines, dropLine{widens, line, "let " + line})
	}
	if len(givings) > 0 {
		listed := make([]string, len(givings))
		for i, g := range givings {
			listed[i] = g[0]
		}
		lines = append(lines, dropLine{widens, strings.Join(listed, "; ") + ".", givings[0][1]})
	}
	var room []string
	for _, e := range ends.order {
		if role := e.target.rev.Role; role == "agent" || strings.HasPrefix(role, "delegated:") {
			room = append(room, e.lines...)
		}
	}
	if len(room) > 0 {
		lines = append(lines, dropLine{narrows, strings.Join(room, "; ") + ".", ""})
	}
	change = append(append(change, d.droppedRoles()...), d.ownerRoom()...)
	return &carriedShown{headlines: lines, change: change, details: append(d.keptRow(counts), details...)}
}

func (d *carrier) headlinesOf(e entryItem, at int, t *tally) [][2]string {
	if e.expired {
		return nil
	}
	who, what := d.nm.whoWhat(e.t, e.at, at)
	give := func(verb, reason, on, end string) [2]string {
		return [2]string{who + verb + what + " on " + on + end, "let " + who + reason + what + " on " + on + end}
	}
	note := func(named []string, later bool) {
		t.count++
		t.entries[e.t] = true
		t.servers = append(t.servers, named...)
		t.later = t.later || later
		for _, k := range d.droppedSigners(at) {
			if !slices.Contains(t.keys, k) {
				t.keys = append(t.keys, k)
			}
		}
		t.below = t.below || e.rec.Case == bundle.CaseBelowNeed
	}
	var out [][2]string
	if e.givesBack() {
		on := serverReach{named: e.lapses, later: e.later, judged: e.rec.Judged, unjudged: e.rec.Unjudged, scoped: true, complement: true}
		out = append(out, give(" regains ", " regain ", on.text(), " when this takes effect"))
		note(e.lapses, e.later)
	}
	if len(e.rec.Unjudged) > 0 {
		out = append(out, give(" may regain ", " possibly regain ", serverReach{named: e.rec.Unjudged}.text(), ""))
		note(e.rec.Unjudged, false)
	}
	return out
}

func (d *carrier) signersLine(keys []int) string {
	named := make([]string, len(keys))
	for i, k := range keys {
		named[i], _ = keyName(d.in.Change.Dropped[k].Key, d.was)
	}
	return strings.Join(named, " or ")
}

func (d *carrier) judgedServers() (judged, unjudged []string) {
	for _, r := range d.plan.Records {
		judged, unjudged = append(judged, r.Judged...), append(unjudged, r.Unjudged...)
	}
	slices.Sort(judged)
	slices.Sort(unjudged)
	judged = slices.Compact(judged)
	return judged, without(slices.Compact(unjudged), judged)
}

var caseTexts = map[bundle.CarryCase]string{
	bundle.CaseNoSigner: " has no signer left: no key of its role in the new policy signed it, so it reaches no server " +
		"enrolled under the new policy, it stops counting at the routine CA, and every entry and retire of it lapses " +
		"unless a record pair keeps it.",
	bundle.CaseBelowNeed: " is below its need: keys of its role in the new policy signed it, but fewer than an entry or a " +
		"retire's target needs, so its entries that touch admin access and the retires whose price it no longer meets " +
		"lapse, and its other entries still act.",
}

func (d *carrier) listing(rec *bundle.DroppedRecord, entries []entryItem, retires []retireItem, ends *endings) string {
	s := []string{"The dropped key's record " + escape(rec.ID) + caseTexts[rec.Case]}
	for _, e := range entries {
		s = append(s, "An entry revokes "+entryText(e.t, d.was)+". It"+status(e.item)+".")
	}
	for i, r := range retires {
		sentence := "A retire ends the record " + escape(r.id) + ", which the coordinator does not serve."
		if r.target != nil {
			sentence = retireSentence(*r.target, d.was)
		}
		s = append(s, sentence+" It"+status(r.item)+".")
		if e, ok := ends.byTarget[r.id]; ok && e.first == [2]int{d.pos[rec.ID], i} {
			for _, l := range e.lines {
				s = append(s, l+".")
			}
		}
	}
	var by []string
	on := map[string][]string{}
	for _, k := range rec.Skipped {
		if _, ok := on[k.By]; !ok {
			by = append(by, k.By)
		}
		on[k.By] = append(on[k.By], k.Server)
	}
	for _, b := range by {
		ends := "a retire that acted under the stored policy ended it"
		if b != "" {
			ends = "the retire in the record " + escape(b) + " ends it"
		}
		s = append(s, "It is skipped on "+serverReach{named: on[b], judged: rec.Judged, scoped: true, complement: true}.text()+
			", where "+ends+".")
	}
	return strings.Join(s, " ")
}

var reasonTexts = map[bundle.CarryReason]string{
	bundle.ReasonThreshold:       "an admin_threshold is above 1",
	bundle.ReasonTargetNotServed: "the coordinator does not serve its target",
	bundle.ReasonNoJudgedServer:  "no server of its scope is judged",
	bundle.ReasonDidNotAct:       "it did not act under the stored policy on ",
	bundle.ReasonRenderSkips:     "the new grants of its server would skip it on ",
	bundle.ReasonOwnerRow:        "the owner may not revoke it by the new grants of ",
}

func status(it item) string {
	judged := func(named []string) string {
		return serverReach{named: named, judged: it.rec.Judged, scoped: true, complement: true}.text()
	}
	var s string
	switch {
	case it.tenantKept:
		s = " is kept at tenant scope"
	case len(it.kept) > 0:
		s = " is kept on " + judged(it.kept)
	case it.v.Reason != bundle.ReasonNone:
		s = " is not carried, because " + reasonTexts[it.v.Reason] + escape(it.v.ReasonServer)
	default:
		s = " is carried and dropped from every record pair"
	}
	if it.acted() {
		s += ", and it acted under the stored policy on " + judged(it.v.ActedOn)
	} else {
		s += ", and it never acted under the stored policy on a judged server"
	}
	if it.expired {
		s += ", and it is past its expiry, which the pair that keeps it does not check"
	}
	return s
}

type ending struct {
	target *held
	first  [2]int
	lines  []string
}

type endings struct {
	byTarget map[string]*ending
	order    []*ending
}

func (d *carrier) endings(records []*bundle.DroppedRecord) *endings {
	type reading struct {
		id                             string
		first                          *[2]int
		stops, stays, judged, unjudged []string
		later, staysLater              bool
	}
	readings, order := map[string]*reading{}, []*reading{}
	for _, rec := range records {
		for i, r := range d.retires(rec) {
			if r.target == nil {
				continue
			}
			g := readings[r.id]
			if g == nil {
				g = &reading{id: r.id}
				readings[r.id], order = g, append(order, g)
			}
			g.stays = union(g.stays, without(r.v.ActedOn, r.lapses))
			g.staysLater = g.staysLater || r.staysLater()
			if !r.givesBack() {
				continue
			}
			if g.first == nil {
				g.first = &[2]int{d.pos[rec.ID], i}
			}
			g.stops, g.judged, g.unjudged = union(g.stops, r.lapses), union(g.judged, rec.Judged), union(g.unjudged, rec.Unjudged)
			g.later = g.later || (r.later && r.target.rev.Scope == names.ScopeTenant)
		}
	}
	out := &endings{byTarget: map[string]*ending{}}
	for _, g := range order {
		servers, later := without(g.stops, g.stays), g.later && !g.staysLater
		if g.first == nil || (len(servers) == 0 && !later) {
			continue
		}
		on := serverReach{named: servers, later: later, judged: g.judged, unjudged: g.unjudged, scoped: true, complement: true}.text()
		e := &ending{target: &d.recs[d.pos[g.id]], first: *g.first}
		for i, t := range e.target.rev.Add.All() {
			if d.counts(t) {
				who, what := d.nm.whoWhat(t, i, d.pos[g.id])
				e.lines = append(e.lines, who+" loses "+what+" again on "+on)
			}
		}
		out.byTarget[g.id], out.order = e, append(out.order, e)
	}
	slices.SortFunc(out.order, func(a, b *ending) int {
		return cmp.Or(cmp.Compare(a.first[0], b.first[0]), cmp.Compare(a.first[1], b.first[1]))
	})
	return out
}

func (d *carrier) keptRow(counts [][2]int) []detail {
	var clauses []string
	for i, n := range counts {
		if n[0]+n[1] == 0 {
			continue
		}
		name, _ := keyName(d.in.Change.Dropped[i].Key, d.was)
		lapse := " lapse"
		if n[1] == 1 {
			lapse = " lapses"
		}
		clauses = append(clauses, "keeps "+counted(n[0], "revocation", "revocations")+" of "+name+", "+strconv.Itoa(n[1])+lapse)
	}
	parts := nonEmpty(strings.Join(clauses, "; it "))
	if len(d.agents) > 0 {
		parts = append(parts, "ends the certificates of the removed keys of "+counted(len(d.agents), "agent", "agents")+
			" ("+strings.Join(escaped(d.agents), ", ")+")")
	}
	if len(parts) == 0 {
		return nil
	}
	return []detail{{"kept", "It " + strings.Join(parts, " and ") + "."}}
}

func (d *carrier) droppedRoles() []string {
	var narrowing, read bool
	for _, k := range d.in.Change.Dropped {
		narrowing, read = narrowing || k.Role == "narrowing", read || k.Role == "agent"
	}
	var out []string
	if narrowing {
		out = append(out, "The narrowing key is dropped, and a carried entry of it can act on a server that refused it for its cap.")
	}
	if narrowing || read {
		out = append(out, "A carried entry of the narrowing key or a read key can act on a server that refused its record "+
			"for another entry, where it never took effect.")
	}
	return out
}

func (d *carrier) ownerRoom() []string {
	tenant, on := 0, map[string]int{}
	for _, p := range d.pairs {
		if s, ok := strings.CutPrefix(p.Scope, names.ScopeServerPrefix); ok {
			on[s] += p.Add.Len()
		} else {
			tenant += p.Add.Len()
		}
	}
	var full []string
	for _, s := range d.in.Servers {
		if s.InNext && tenant+on[s.Name] >= ownerRoom {
			full = append(full, s.Name)
		}
	}
	if len(full) == 0 {
		return nil
	}
	judged, unjudged := d.judgedServers()
	return []string{"The carried entries for " + serverReach{named: full, judged: judged, unjudged: unjudged, scoped: true,
		complement: true}.text() + " reach 1,200, which fills the owner room there, so later owner records there are refused with Cap."}
}

type serverReach struct {
	named, judged, unjudged []string
	later, scoped           bool
	complement              bool
}

func (r serverReach) text() string {
	if r.scoped && r.later && len(r.unjudged) == 0 && len(r.named) == len(r.judged) {
		return tenantScope
	}
	if len(r.named) <= namedServers {
		items := escaped(r.named)
		if r.later {
			items = append(items, "every server enrolled later")
		}
		return strings.Join(items, ", ")
	}
	if r.scoped && r.complement {
		scope := r.judged
		all := "every judged server of its scope"
		if r.later {
			scope, all = union(r.judged, r.unjudged), tenantScope
		}
		if out := without(scope, slices.Sorted(slices.Values(r.named))); len(out) <= namedServers &&
			len(out) == len(scope)-len(r.named) {
			if len(out) == 0 {
				return all
			}
			return all + " but " + strings.Join(escaped(out), ", ")
		}
	}
	s := strconv.Itoa(len(r.named)) + " servers"
	if r.later {
		s += " and every server enrolled later"
	}
	return s
}

func union(a, b []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(a, b))))
}

func without(all, left []string) []string {
	gone := make(map[string]bool, len(left))
	for _, s := range left {
		gone[s] = true
	}
	var out []string
	for _, s := range all {
		if !gone[s] {
			out = append(out, s)
		}
	}
	return out
}
