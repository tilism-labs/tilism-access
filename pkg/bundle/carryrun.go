package bundle

import (
	"cmp"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

type carryServer struct {
	CarryServer
	// head and next are the scopes of its documents, or nil for a document that the caller lacks. Each is built once, as
	// the run starts, since every document's sets go into the run's [classUniverse].
	head, next *scope
	retired    bitSet
}

type bitSet []uint64

func newBitSet(n int) bitSet { return make(bitSet, (n+63)/64) }

func (b bitSet) add(i int) { b[i/64] |= 1 << (i % 64) }

func (b bitSet) has(i int) bool { return b[i/64]&(1<<(i%64)) != 0 }

type retirer struct {
	rec     *Record
	targets []*Record
}

type listedRetirer struct {
	rec     *Record
	targets []int
}

// listing is a listed record and its case. have is how many keys of its role in next signed it, which decided the case
// and decides where its items lapse ([listing.lapsesOn]).
type listing struct {
	rec  *Record
	kase CarryCase
	have int
}

// lapsesOn reports whether the listed record's signatures by next are fewer than items need by the next document of srv,
// where items are 1 entry of the record or 1 entry of each class of a retire's target. A record of case 1 has no such
// signature, so it holds of every item.
func (l listing) lapsesOn(srv *carryServer, items []item) bool {
	return pricer{s: srv.next}.short(l.rec, l.have, items)
}

// lapseRule reports whether an item of a listed record lapses by its record's case on a judged server, whether or not it
// acted there: [listing.lapsesOn] for an entry and [carryRun.retireLapsesOn] for a retire.
type lapseRule func(*carryServer) bool

// lapsesSomewhere is [Verdict.LapsesSomewhere] of an item of the listed record of l whose rule is lapses: always in case 1,
// and otherwise when lapses holds on 1 of judged.
func (l listing) lapsesSomewhere(judged []judgedServer, lapses lapseRule) bool {
	return l.kase == CaseNoSigner || slices.ContainsFunc(judged, func(js judgedServer) bool { return lapses(js.srv) })
}

type carryRun struct {
	in      CarryInput
	dropped droppedSet
	recs    []Record
	byID    map[string]*Record
	// classes are the classes of each record's entries by every scope of the run, keyed by the record, which is 1 of recs,
	// whose array does not move after load.
	classes   map[*Record]entryClasses
	retirers  []retirer
	targetsOf map[string][]*Record
	retiresOf map[string][]*Record
	servers   []*carryServer
	// nextServers are the servers of next, in name order. Its capacity is its length, so an append through a record's
	// share of it copies the list.
	nextServers []*carryServer
	headServers []*carryServer
	blindHead   []*carryServer
	// head and next are the scopes of the policies' keys, which hold no admin principal. head judges a retire on a server of
	// blindHead, and next judges a case on a server that has no next document.
	head, next     *scope
	listed         []listing
	listedAt       map[string]int
	listedRetirers []listedRetirer
}

func newCarryRun(in CarryInput) (*carryRun, error) {
	run := &carryRun{
		in: in, dropped: newDroppedSet(in.Change.Dropped), listedAt: map[string]int{},
		head: scopeOf(&in.Change.HeadKeys), next: scopeOf(&in.Change.NextKeys),
	}
	if err := run.load(); err != nil {
		return nil, err
	}
	for i := range in.Servers {
		s := in.Servers[i]
		run.servers = append(run.servers, &carryServer{CarryServer: s, head: scopeOf(s.Head), next: scopeOf(s.Next)})
	}
	slices.SortFunc(run.servers, func(a, b *carryServer) int { return cmp.Compare(a.Name, b.Name) })
	for _, srv := range run.servers {
		if srv.InNext {
			run.nextServers = append(run.nextServers, srv)
		}
		switch {
		case srv.Head != nil:
			run.headServers = append(run.headServers, srv)
		case srv.InHead:
			run.blindHead = append(run.blindHead, srv)
		}
	}
	run.nextServers = slices.Clip(run.nextServers)
	run.classify()
	return run, nil
}

func scopeOf(g *Grants) *scope {
	if g == nil {
		return nil
	}
	s := newScope(*g)
	return &s
}

// load reads every record as a walk reads one, in ascending ID order. A record that does not load, or whose bytes do not
// hash to its ID, is an error and not a record that is left out, since a record left out could lapse unseen.
func (run *carryRun) load() error {
	run.recs = make([]Record, 0, len(run.in.Records))
	for i, st := range run.in.Records {
		if st.Load == nil {
			return fmt.Errorf("record %d: %w", i, refuse(ErrUnloadable, "no way to load the bytes"))
		}
		raw, err := st.bytes()
		if err != nil {
			return fmt.Errorf("record %d: %w: %w", i, ErrUnloadable, err)
		}
		rev, items, err := readRecord(st.Namespace, raw)
		if err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		if rev.Tenant != run.in.Change.Tenant {
			return fmt.Errorf("record %d: %w", i, refuse(ErrScope, "the record is for tenant %s, not for tenant %s", quote([]byte(rev.Tenant)), quote([]byte(run.in.Change.Tenant))))
		}
		// The keys are copied because a store may reuse 1 buffer for the signers of every record. A record with none keeps an
		// empty set and not a nil one, so a walk counts it at 0 signers.
		keys := append([]ssh.PublicKey{}, st.Signers...)
		run.recs = append(run.recs, Record{id: st.ID, rev: rev, items: items, keys: keys})
	}
	slices.SortFunc(run.recs, func(a, b Record) int { return cmp.Compare(a.id, b.id) })
	run.byID = make(map[string]*Record, len(run.recs))
	for i := range run.recs {
		r := &run.recs[i]
		if _, dup := run.byID[r.id]; dup {
			return refuse(ErrDuplicateID, "record %s is held twice", quote([]byte(r.id)))
		}
		run.byID[r.id] = r
	}
	run.indexRetires()
	return nil
}

// indexRetires reads each record's retires once, after byID holds every record. A retire that repeats a target counts
// once, which changes no rule.
func (run *carryRun) indexRetires() {
	run.targetsOf = map[string][]*Record{}
	run.retiresOf = map[string][]*Record{}
	for i := range run.recs {
		q := &run.recs[i]
		var targets []*Record
		seen := map[string]bool{}
		for _, id := range q.rev.Retire.All() {
			t := run.byID[id]
			if t == nil || seen[id] {
				continue
			}
			seen[id] = true
			targets = append(targets, t)
			run.retiresOf[id] = append(run.retiresOf[id], q)
		}
		if len(targets) > 0 {
			run.retirers = append(run.retirers, retirer{rec: q, targets: targets})
			run.targetsOf[q.id] = targets
		}
	}
}

func (run *carryRun) classify() {
	u := newClassUniverse()
	u.widen(run.head)
	u.widen(run.next)
	for _, srv := range run.servers {
		for _, s := range []*scope{srv.head, srv.next} {
			if s != nil {
				u.widen(s)
			}
		}
	}
	run.classes = make(map[*Record]entryClasses, len(run.recs))
	for i := range run.recs {
		run.classes[&run.recs[i]] = u.classes(run.recs[i].items)
	}
}

// classesOf are the classes of r's entries ([entryClasses]). r must be 1 of the run's records; any other is a fault of
// the package, which panics.
func (run *carryRun) classesOf(r *Record) entryClasses {
	c, ok := run.classes[r]
	if !ok {
		panic("bundle: the carry read a record that is not of its input")
	}
	return c
}

func (run *carryRun) reps(r *Record) []item { return run.classesOf(r).reps }

func (run *carryRun) counted(s *scope, r *Record) *Record { return s.countedBy(r, run.reps(r)) }

func (run *carryRun) plan() Plan {
	for i := range run.recs {
		r := &run.recs[i]
		if !run.signedByDropped(r) || run.spent(r) {
			continue
		}
		have := run.nextSigners(r)
		if kase := run.caseOf(r, have); kase != 0 {
			run.listedAt[r.id] = len(run.listed)
			run.listed = append(run.listed, listing{r, kase, have})
		}
	}
	run.indexListedRetirers()
	var out Plan
	for at := range run.listed {
		if dr, ok := run.judge(at); ok {
			out.Records = append(out.Records, dr)
		}
	}
	return out
}

func (run *carryRun) indexListedRetirers() {
	for _, q := range run.retirers {
		var targets []int
		for _, t := range q.targets {
			if at, ok := run.listedAt[t.id]; ok {
				targets = append(targets, at)
			}
		}
		if len(targets) > 0 {
			run.listedRetirers = append(run.listedRetirers, listedRetirer{q.rec, targets})
		}
	}
}

func (run *carryRun) signedByDropped(r *Record) bool {
	return run.dropped.signed(r.rev.Role, r.keys)
}

func (run *carryRun) spent(r *Record) bool {
	return !run.in.Clock.IsZero() && Spent(r.rev, run.in.Clock)
}

func (run *carryRun) nextSigners(r *Record) int {
	keys, _ := run.next.roleKeys(r.rev.Role)
	return countKeys(keys, r.keys)
}

// caseOf is the case of r, which have keys of its role in next signed, or 0 when r keeps full support by next: have is
// not 0, and as many as its most demanding entry and the price of each target of its retires need on every server of its
// scope.
func (run *carryRun) caseOf(r *Record, have int) CarryCase {
	if have == 0 {
		return CaseNoSigner
	}
	for _, p := range run.nextPricers(r) {
		if run.belowNeed(p, r, have) {
			return CaseBelowNeed
		}
	}
	return 0
}

// belowNeed reports whether have signatures are fewer than r's entries need by p, or than the price of a held target of
// its retires. A target is priced whether or not it applies to the server, which is only wider at an admin_threshold above
// 1, where nothing is carried.
func (run *carryRun) belowNeed(p pricer, r *Record, have int) bool {
	if p.short(r, have, run.reps(r)) {
		return true
	}
	return slices.ContainsFunc(run.targetsOf[r.id], func(t *Record) bool { return p.short(r, have, run.reps(t)) })
}

// pricer prices an entry by a scope. blind is set for the scope of next's policy keys on a server whose document the caller
// lacks, which holds no admin principal and so cannot tell which entries touch admin access there.
type pricer struct {
	s     *scope
	blind bool
}

// need is how many admin keys the entry needs ([scope.need]). A blind pricer asks the threshold for every entry that is not
// a key, since any of them may be for an admin principal of the missing document, and so errs toward listing a record.
func (p pricer) need(it item) int {
	if p.blind && it.kind != tKey {
		return p.s.threshold()
	}
	return p.s.need(it)
}

func (p pricer) mostNeeded(items []item) int {
	need := 1
	for _, it := range items {
		need = max(need, p.need(it))
	}
	return need
}

// nextPricers are the pricers that judge r's case: the next document of each server of next in its scope, next's policy
// keys once for the servers that have none, and next's policy keys alone when no server of next is in its scope.
func (run *carryRun) nextPricers(r *Record) []pricer {
	servers := run.inScope(r)
	if len(servers) == 0 {
		return []pricer{{s: run.next}}
	}
	var out []pricer
	blind := false
	for _, srv := range servers {
		if srv.next == nil {
			blind = true
			continue
		}
		out = append(out, pricer{s: srv.next})
	}
	if blind {
		out = append(out, pricer{s: run.next, blind: true})
	}
	return out
}

// short reports whether have signatures of r are fewer than items need by p, where items hold 1 entry of each class. An
// owner record needs the most that any of items needs and a record of any other role needs 1, the 1 price that both a
// record's case and where its items lapse read.
func (p pricer) short(r *Record, have int, items []item) bool {
	if have >= p.s.threshold() {
		return false
	}
	need := 1
	if r.rev.Role == "owner" {
		need = p.mostNeeded(items)
	}
	return have < need
}

// inScope are the servers of next that r's scope reaches, in name order. Callers only read the list, which the records
// of the tenant share, and each list's capacity is its length, so an append copies it rather than writing into the
// shared array.
func (run *carryRun) inScope(r *Record) []*carryServer {
	name, all, ok := r.rev.reach(run.in.Change.Tenant)
	switch {
	case !ok:
		return nil
	case all:
		return run.nextServers
	}
	i, found := slices.BinarySearchFunc(run.nextServers, name, func(srv *carryServer, name string) int { return cmp.Compare(srv.Name, name) })
	if !found {
		return nil
	}
	return run.nextServers[i : i+1 : i+1]
}

// judgedServer is a judged server of a listed record's scope, and skipped is set where step 1 leaves the record out. The
// rules of acting judge every judged server, skipped or not, because a helper cannot tell which servers step 1 skipped
// and the tool must reach the verdict that the helper reaches.
type judgedServer struct {
	srv     *carryServer
	head    *Record
	skipped bool
	by      string
}

// judge builds the verdicts of the listed record at position at, and reports false when step 1 skips it on every judged
// server of its scope.
func (run *carryRun) judge(at int) (DroppedRecord, bool) {
	l := run.listed[at]
	r := l.rec
	dr := DroppedRecord{ID: r.id, Role: r.rev.Role, Scope: r.rev.Scope, Case: l.kase}
	servers := run.inScope(r)
	judged := make([]judgedServer, 0, len(servers))
	kept := 0
	end := ending{rec: r, at: at, retiredBy: run.retiresOf[r.id]}
	end.underHead = run.retiresUnderHead(end, servers)
	for _, srv := range servers {
		if !srv.judged() {
			dr.Unjudged = append(dr.Unjudged, srv.Name)
			continue
		}
		js := judgedServer{srv: srv}
		js.by, js.skipped = run.endedOn(end, srv)
		if !js.skipped {
			kept++
		}
		judged = append(judged, js)
	}
	// A record is left out only when it was ended on every server of its scope, and a server that is not judged may still
	// hold it in force.
	if len(judged) > 0 && kept == 0 && len(dr.Unjudged) == 0 {
		return DroppedRecord{}, false
	}
	for i := range judged {
		js := &judged[i]
		dr.Judged = append(dr.Judged, js.srv.Name)
		if js.skipped {
			dr.Skipped = append(dr.Skipped, Skip{js.srv.Name, js.by})
		}
		if js.srv.InHead {
			js.head = run.counted(js.srv.head, r)
		}
	}
	gated := run.in.Change.ThresholdAbove1()
	sets := serverSetsOf(judged)
	dr.Entries = run.entryVerdicts(gated, judged, sets, l)
	byTarget := map[string]RetireVerdict{}
	for _, id := range r.rev.Retire.All() {
		v, ok := byTarget[id]
		if !ok {
			v = run.retireVerdict(gated, judged, sets, l, id)
			byTarget[id] = v
		}
		dr.Retires = append(dr.Retires, v)
	}
	return dr, true
}

type ending struct {
	rec       *Record
	at        int
	retiredBy []*Record
	underHead map[string]bool
}

// endedOn reports whether a retire ended the listed record of end on the judged server, and for a server that only next
// holds, the record that holds the retire.
func (run *carryRun) endedOn(end ending, srv *carryServer) (by string, ended bool) {
	if len(end.retiredBy) == 0 {
		return "", false
	}
	if srv.InHead {
		return "", run.retiredUnderHead(srv).has(end.at)
	}
	for _, q := range end.retiredBy {
		if q.rev.appliesTo(srv.Next.Tenant, srv.Name) && (end.underHead[q.id] || run.keptByNext(q, end.rec, srv)) {
			return q.id, true
		}
	}
	return "", false
}

// retiredUnderHead are the listed records that the walk of the server's head document retires, by their positions, by the
// rule that render and the digest run, read once for the server from the listed retirers alone.
func (run *carryRun) retiredUnderHead(srv *carryServer) bitSet {
	if srv.retired == nil {
		srv.retired = run.retiredListed(srv.head)
	}
	return srv.retired
}

// retiredListed are the listed records that the walk of the document of s retires, by their positions. A record's verdict
// reads only the retires that name it, and step 1 asks only about listed records, so it reads only the listed retirers
// and their listed targets.
func (run *carryRun) retiredListed(s *scope) bitSet {
	named := make([]uint8, len(run.listed))
	for _, q := range run.listedRetirers {
		if !q.rec.rev.appliesTo(s.g.Tenant, s.g.Server) {
			continue
		}
		counted := run.counted(s, q.rec)
		if counted.refused {
			continue
		}
		for _, at := range q.targets {
			named[at] = max(named[at], sig8(counted.signers))
		}
	}
	out := newBitSet(len(run.listed))
	for at, most := range named {
		if t := run.listed[at].rec; most > 0 && t.rev.appliesTo(s.g.Tenant, s.g.Server) && run.retiredBy(s, t, most) {
			out.add(at)
		}
	}
	return out
}

// retiredBy reports whether a retire of named signatures retires the held record t by the document of s, by the walk's own
// rule at t's price. No entry needs more than the threshold, so a retire that has the threshold pays any price, and t's
// entries are read only below it.
func (run *carryRun) retiredBy(s *scope, t *Record, named uint8) bool {
	price := uint8(1)
	if int(named) < s.threshold() {
		price = retirePrice(*s, run.reps(t))
	}
	return pays(named, price, t.rev.Retire.Len() > 0)
}

// retiresUnderHead are the IDs of the records whose retire of the record of end acted under head, or may have, for a server
// that only next holds to skip it by. It is nil when no server of servers is one that only next holds.
func (run *carryRun) retiresUnderHead(end ending, servers []*carryServer) map[string]bool {
	if !slices.ContainsFunc(servers, func(srv *carryServer) bool { return !srv.InHead }) {
		return nil
	}
	out := make(map[string]bool, len(end.retiredBy))
	for _, q := range end.retiredBy {
		out[q.id] = run.actedUnderHead(q, end.rec) || run.mayHaveActedUnderHead(q, end.rec)
	}
	return out
}

func (run *carryRun) actedUnderHead(q, target *Record) bool {
	return slices.ContainsFunc(run.headServers, func(srv *carryServer) bool {
		s := srv.head
		return q.rev.appliesTo(s.g.Tenant, s.g.Server) && run.retireActs(s, run.counted(s, q), target)
	})
}

// mayHaveActedUnderHead reports whether the retire of q that names target could have acted on a server of head whose
// document the caller lacks. The verdict there is unknown, and a skip is the safe one, since a carry never gives back what
// the owner may have ended.
func (run *carryRun) mayHaveActedUnderHead(q, target *Record) bool {
	return slices.ContainsFunc(run.blindHead, func(srv *carryServer) bool {
		return q.rev.appliesTo(run.in.Change.Tenant, srv.Name) && target.rev.appliesTo(run.in.Change.Tenant, srv.Name) &&
			run.retires(run.head, run.counted(run.head, q), target)
	})
}

func (run *carryRun) keptByNext(q, target *Record, srv *carryServer) bool {
	_, listed := run.listedAt[q.id]
	return listed && target.rev.Retire.Len() == 0 && srv.next.holds(q.rev, run.reps(q), 1)
}

func (run *carryRun) retireActs(s *scope, q, target *Record) bool {
	return target.rev.appliesTo(s.g.Tenant, s.g.Server) && run.retires(s, q, target)
}

func (run *carryRun) retires(s *scope, q, target *Record) bool {
	return !q.refused && run.retiredBy(s, target, sig8(q.signers))
}

func (s scope) acts(r *Record, it item) bool {
	if r.signers == 0 {
		return false
	}
	_, err := s.check(r.rev.Role, it)
	return err == nil && s.nowAdmin(r, it) == ""
}

// entryVerdicts judges each class once, when an entry of it is first read, since every scope of the run reads the entries
// of 1 class alike ([entryClasses]). An entry that no longer counts by the clock gets only its class's LapsesSomewhere,
// since no rule of lapsing reads an entry's expiry.
func (run *carryRun) entryVerdicts(gated bool, judged []judgedServer, sets serverSets, l listing) []EntryVerdict {
	r := l.rec
	classes := run.classesOf(r)
	byClass := make([]*Verdict, len(classes.reps))
	asOne := &Record{rev: Revocation{Role: r.rev.Role}, signers: 1}
	out := make([]EntryVerdict, len(r.items))
	for i, it := range r.items {
		c := classes.of[i]
		if byClass[c] == nil {
			cv := run.entryVerdict(gated, judged, sets, l, asOne, classes.reps[c:c+1])
			byClass[c] = &cv
		}
		v := EntryVerdict{Target: r.rev.Add.At(i), Counts: run.in.Clock.IsZero() || !it.expired(run.in.Clock), Verdict: *byClass[c]}
		if !v.Counts {
			v.Verdict = refused(gated, ReasonExpired)
			v.LapsesSomewhere = byClass[c].LapsesSomewhere
		}
		out[i] = v
	}
	return out
}

func (run *carryRun) entryVerdict(gated bool, judged []judgedServer, sets serverSets, l listing, asOne *Record, rep []item) Verdict {
	it := rep[0]
	lapses := func(srv *carryServer) bool { return l.lapsesOn(srv, rep) }
	v := decide(gated, judged, sets, lapses, func(ls judgedServer) serverResult {
		var o serverResult
		if ls.head != nil {
			if o.acted = ls.srv.head.acts(ls.head, it); !o.acted {
				o.refusal = ReasonDidNotAct
				return o
			}
		}
		next := ls.srv.next
		if next.nowAdmin(asOne, it) != "" {
			o.refusal = ReasonRenderSkips
		} else if _, err := next.check("owner", it); err != nil {
			o.refusal = ReasonOwnerRow
		}
		return o
	})
	v.LapsesSomewhere = l.lapsesSomewhere(judged, lapses)
	return v
}

func (run *carryRun) retireVerdict(gated bool, judged []judgedServer, sets serverSets, l listing, target string) RetireVerdict {
	t := run.byID[target]
	v := RetireVerdict{Target: target, Served: t != nil}
	var price []item
	if t != nil {
		price = run.reps(t)
	}
	lapses := func(srv *carryServer) bool { return run.retireLapsesOn(l, srv, price) }
	if t == nil {
		v.Verdict = refused(gated, ReasonTargetNotServed)
	} else {
		v.Verdict = run.servedRetireVerdict(gated, judged, sets, lapses, t)
	}
	v.LapsesSomewhere = l.lapsesSomewhere(judged, lapses)
	return v
}

func (run *carryRun) servedRetireVerdict(gated bool, judged []judgedServer, sets serverSets, lapses lapseRule, t *Record) Verdict {
	reached := slices.DeleteFunc(slices.Clone(judged), func(ls judgedServer) bool {
		return !t.rev.appliesTo(ls.srv.Next.Tenant, ls.srv.Name)
	})
	if len(reached) != len(judged) {
		sets = serverSetsOf(reached)
	}
	return decide(gated, reached, sets, lapses, func(ls judgedServer) serverResult {
		if ls.head == nil {
			// Nothing acted here under head, so the carried retire, which has 1 signature, must meet the price of its target
			// by next's document, and a target that holds a retire has none.
			if !run.retiredBy(ls.srv.next, t, 1) {
				return serverResult{refusal: ReasonDidNotAct}
			}
			return serverResult{}
		}
		if acted := run.retireActs(ls.srv.head, ls.head, t); !acted {
			return serverResult{refusal: ReasonDidNotAct}
		}
		return serverResult{acted: true}
	})
}

func (run *carryRun) retireLapsesOn(l listing, srv *carryServer, price []item) bool {
	return !srv.next.holds(l.rec.rev, run.reps(l.rec), l.have) || l.lapsesOn(srv, price)
}

type serverResult struct {
	acted   bool
	refusal CarryReason
}

// refused is the verdict on an item that nothing is judged of: the gate's reason when a threshold is above 1, and why
// otherwise.
func refused(gated bool, why CarryReason) Verdict {
	if gated {
		why = ReasonThreshold
	}
	return Verdict{Reason: why}
}

// decide carries an item only when it passes on every judged server, so that a record never reaches a server where an item
// does not pass. The reason names the first server in name order where the item does not pass.
func decide(gated bool, judged []judgedServer, sets serverSets, lapses lapseRule, on func(judgedServer) serverResult) Verdict {
	var v Verdict
	var acted, lapsed []string
	refusal, at := ReasonNone, ""
	for _, ls := range judged {
		o := on(ls)
		if o.acted && !ls.skipped {
			acted = append(acted, ls.srv.Name)
			if lapses(ls.srv) {
				lapsed = append(lapsed, ls.srv.Name)
			}
		}
		if refusal == ReasonNone && o.refusal != ReasonNone {
			refusal, at = o.refusal, ls.srv.Name
		}
	}
	v.ActedOn = sets.actedOn(acted)
	switch {
	case gated:
		v.Reason = ReasonThreshold
	case refusal != ReasonNone:
		v.Reason, v.ReasonServer = refusal, at
	case len(sets.kept) == 0:
		v.Reason = ReasonNoJudgedServer
	default:
		v.Carried, v.CarryOn = true, sets.kept
	}
	v.LapsesOn = lapsedOn(v.ActedOn, lapsed)
	return v
}

// lapsedOn is lapsed, as actedOn itself when it names all of them, so that a verdict holds no second list of the same
// servers.
func lapsedOn(actedOn, lapsed []string) []string {
	if len(lapsed) == len(actedOn) {
		return actedOn
	}
	return slices.Clip(lapsed)
}

// serverSets are server lists that the verdicts on a listed record's items share. Each list is built once by
// [serverSetsOf] and never written after, and its capacity is its length, so an append through any verdict copies the list
// rather than writing into another verdict's.
type serverSets struct {
	kept, withHead []string
}

func serverSetsOf(judged []judgedServer) serverSets {
	var s serverSets
	for _, ls := range judged {
		if ls.skipped {
			continue
		}
		s.kept = append(s.kept, ls.srv.Name)
		if ls.head != nil {
			s.withHead = append(s.withHead, ls.srv.Name)
		}
	}
	return serverSets{kept: slices.Clip(s.kept), withHead: slices.Clip(s.withHead)}
}

// actedOn is acted, as the share of withHead when it names all of them: an item acts only on a kept server with a
// document of head, so a list as long as withHead is withHead.
func (s serverSets) actedOn(acted []string) []string {
	if len(acted) == len(s.withHead) {
		return s.withHead
	}
	return slices.Clip(acted)
}
