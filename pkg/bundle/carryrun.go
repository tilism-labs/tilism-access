package bundle

import (
	"cmp"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

// pricedScope is a [scope] that caches the price of a retire of each held record, 1 byte rather than the walk's 36-byte
// slot, since a run keeps a cache for each of up to 8,192 documents. The cache is keyed by the record, whose array in
// carryRun.recs does not move after load.
type pricedScope struct {
	scope
	prices map[*Record]uint8
}

func newPricedScope(g Grants) *pricedScope {
	return &pricedScope{scope: newScope(g), prices: map[*Record]uint8{}}
}

func (p *pricedScope) price(t *Record) uint8 {
	price, ok := p.prices[t]
	if !ok {
		price = retirePrice(p.scope, t)
		p.prices[t] = price
	}
	return price
}

func (p *pricedScope) retiredBy(t *Record, named uint8) bool {
	return pays(named, p.price(t), t.rev.Retire.Len() > 0)
}

// docScope is a grants document and its [pricedScope], built when a rule first reads it and then kept, so that a document
// costs 1 scope however many records it judges.
type docScope struct {
	g *Grants
	s *pricedScope
}

func (d *docScope) scope() *pricedScope {
	if d.s == nil {
		d.s = newPricedScope(*d.g)
	}
	return d.s
}

type carryServer struct {
	CarryServer
	head, next docScope
	retired    map[string]bool
}

func (s *carryServer) headScope() *pricedScope { return s.head.scope() }
func (s *carryServer) nextScope() *pricedScope { return s.next.scope() }

type retirer struct {
	rec     *Record
	targets []*Record
}

type carryRun struct {
	in          CarryInput
	dropped     map[string]map[string]bool
	recs        []Record
	byID        map[string]*Record
	retirers    []retirer
	targetsOf   map[string][]*Record
	retiresOf   map[string][]*Record
	servers     []*carryServer
	headServers []*carryServer
	blindHead   []*carryServer
	// head and next are the scopes of the policies' keys, which hold no admin principal. head judges a retire on a server of
	// blindHead, and next judges a case on a server that has no next document.
	head, next *pricedScope
	listed     map[string]bool
}

func newCarryRun(in CarryInput) (*carryRun, error) {
	run := &carryRun{
		in: in, dropped: map[string]map[string]bool{}, listed: map[string]bool{},
		head: newPricedScope(in.Change.HeadKeys), next: newPricedScope(in.Change.NextKeys),
	}
	for _, d := range in.Change.Dropped {
		if run.dropped[d.Role] == nil {
			run.dropped[d.Role] = map[string]bool{}
		}
		run.dropped[d.Role][blob(d.Key)] = true
	}
	if err := run.load(); err != nil {
		return nil, err
	}
	for i := range in.Servers {
		srv := &carryServer{CarryServer: in.Servers[i], head: docScope{g: in.Servers[i].Head}, next: docScope{g: in.Servers[i].Next}}
		run.servers = append(run.servers, srv)
	}
	slices.SortFunc(run.servers, func(a, b *carryServer) int { return cmp.Compare(a.Name, b.Name) })
	for _, srv := range run.servers {
		switch {
		case srv.Head != nil:
			run.headServers = append(run.headServers, srv)
		case srv.InHead:
			run.blindHead = append(run.blindHead, srv)
		}
	}
	return run, nil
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

func (run *carryRun) plan() Plan {
	type listing struct {
		rec  *Record
		kase CarryCase
	}
	var cands []listing
	for i := range run.recs {
		r := &run.recs[i]
		if !run.signedByDropped(r) || run.spent(r) {
			continue
		}
		if kase := run.caseOf(r); kase != 0 {
			cands = append(cands, listing{r, kase})
			run.listed[r.id] = true
		}
	}
	var out Plan
	for _, c := range cands {
		if dr, ok := run.judge(c.rec, c.kase); ok {
			out.Records = append(out.Records, dr)
		}
	}
	return out
}

func (run *carryRun) signedByDropped(r *Record) bool {
	blobs := run.dropped[r.rev.Role]
	return slices.ContainsFunc(r.keys, func(k ssh.PublicKey) bool { return blobs[blob(k)] })
}

func (run *carryRun) spent(r *Record) bool {
	return !run.in.Clock.IsZero() && Spent(r.rev, run.in.Clock)
}

// caseOf is the case of r by next, or 0 when r keeps full support there: some key of its role in next signed it, and as many
// as its most demanding entry and the price of each target of its retires need on every server of its scope.
func (run *carryRun) caseOf(r *Record) CarryCase {
	keys, _ := run.next.roleKeys(r.rev.Role)
	have := countKeys(keys, r.keys)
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

// belowNeed reports whether have signatures are fewer than r needs by p. A record that has p's threshold reads none of its
// entries, since no entry needs more than the threshold ([pricer.need]).
func (run *carryRun) belowNeed(p pricer, r *Record, have int) bool {
	return have < p.s.threshold() && have < run.need(p, r)
}

// pricer prices an entry by a scope. blind is set for the scope of next's policy keys on a server whose document the caller
// lacks, which holds no admin principal and so cannot tell which entries touch admin access there.
type pricer struct {
	s     *pricedScope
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

func (p pricer) price(t *Record) int {
	if p.blind {
		return p.mostNeeded(t.items)
	}
	return int(p.s.price(t))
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
		if srv.Next == nil {
			blind = true
			continue
		}
		out = append(out, pricer{s: srv.nextScope()})
	}
	if blind {
		out = append(out, pricer{s: run.next, blind: true})
	}
	return out
}

// need is how many signatures r has to have by p: for an owner record the most that any entry needs and the price of each
// target that the caller holds, and 1 for every other role. A target is priced whether or not it applies to the server,
// which is only wider at an admin_threshold above 1, where nothing is carried.
func (run *carryRun) need(p pricer, r *Record) int {
	if r.rev.Role != "owner" {
		return 1
	}
	need := p.mostNeeded(r.items)
	for _, t := range run.targetsOf[r.id] {
		need = max(need, p.price(t))
	}
	return need
}

// inScope are the servers of next that r's scope reaches, in name order.
func (run *carryRun) inScope(r *Record) []*carryServer {
	var out []*carryServer
	for _, srv := range run.servers {
		if srv.InNext && r.rev.appliesTo(run.in.Change.Tenant, srv.Name) {
			out = append(out, srv)
		}
	}
	return out
}

// judgedServer is a judged server of a listed record's scope, and skipped is set where step 1 leaves the record out. The
// rules of acting judge every judged server, skipped or not, because a helper cannot tell which servers step 1 skipped
// and the tool must reach the verdict that the helper reaches.
type judgedServer struct {
	srv     *carryServer
	head    *Record
	skipped bool
}

// judge builds the verdicts of the listed record r, which is in kase, and reports false when step 1 skips it on every judged
// server of its scope.
func (run *carryRun) judge(r *Record, kase CarryCase) (DroppedRecord, bool) {
	dr := DroppedRecord{ID: r.id, Role: r.rev.Role, Scope: r.rev.Scope, Case: kase}
	var judged []judgedServer
	kept := 0
	servers := run.inScope(r)
	underHead := run.retiresUnderHead(r, servers)
	for _, srv := range servers {
		if !srv.judged() {
			dr.Unjudged = append(dr.Unjudged, srv.Name)
			continue
		}
		dr.Judged = append(dr.Judged, srv.Name)
		js := judgedServer{srv: srv}
		if by, ended := run.endedOn(r, srv, underHead); ended {
			dr.Skipped = append(dr.Skipped, Skip{srv.Name, by})
			js.skipped = true
		} else {
			kept++
		}
		if srv.InHead {
			js.head = srv.headScope().counted(r)
		}
		judged = append(judged, js)
	}
	// A record is left out only when it was ended on every server of its scope, and a server that is not judged may still
	// hold it in force.
	if len(dr.Judged) > 0 && kept == 0 && len(dr.Unjudged) == 0 {
		return DroppedRecord{}, false
	}
	gated := run.in.Change.ThresholdAbove1()
	asOne := &Record{rev: Revocation{Role: r.rev.Role}, signers: 1}
	sets := serverSetsOf(judged)
	for i, it := range r.items {
		dr.Entries = append(dr.Entries, run.entryVerdict(gated, judged, sets, r, asOne, i, it))
	}
	byTarget := map[string]RetireVerdict{}
	for _, id := range r.rev.Retire.All() {
		v, ok := byTarget[id]
		if !ok {
			v = run.retireVerdict(gated, judged, sets, id)
			byTarget[id] = v
		}
		dr.Retires = append(dr.Retires, v)
	}
	return dr, true
}

// endedOn reports whether a retire ended r on the judged server and, for a server that only next holds, the record that
// holds the retire. underHead is [carryRun.retiresUnderHead] of r.
func (run *carryRun) endedOn(r *Record, srv *carryServer, underHead map[string]bool) (by string, ended bool) {
	if srv.InHead {
		return "", srv.retiredUnderHead(run.retirers)[r.id]
	}
	for _, q := range run.retiresOf[r.id] {
		if q.rev.appliesTo(srv.Next.Tenant, srv.Name) && (underHead[q.id] || run.keptByNext(q, r, srv)) {
			return q.id, true
		}
	}
	return "", false
}

// retiredUnderHead are the records that the walk of head's document retires, by the rule that render and the digest run
// ([retiredIDs]).
func (s *carryServer) retiredUnderHead(retirers []retirer) map[string]bool {
	if s.retired == nil {
		s.retired = s.headScope().retiredAmong(retirers)
	}
	return s.retired
}

// retiredAmong are the IDs of the targets of retirers that the walk of the document retires, as [retiredIDs] decides over
// every held record. No record that no retirer names can be retired, so it reads only the retirers and the prices of
// their held targets.
func (p *pricedScope) retiredAmong(retirers []retirer) map[string]bool {
	named := map[*Record]uint8{}
	for _, q := range retirers {
		if !q.rec.rev.appliesTo(p.g.Tenant, p.g.Server) {
			continue
		}
		counted := p.counted(q.rec)
		if counted.refused {
			continue
		}
		for _, t := range q.targets {
			named[t] = max(named[t], sig8(counted.signers))
		}
	}
	out := map[string]bool{}
	for t, most := range named {
		if t.rev.appliesTo(p.g.Tenant, p.g.Server) && p.retiredBy(t, most) {
			out[t.id] = true
		}
	}
	return out
}

// retiresUnderHead are the IDs of the records whose retire of r acted under head, or may have, for a server that only next
// holds to skip r by. It is nil when no server of servers is one that only next holds.
func (run *carryRun) retiresUnderHead(r *Record, servers []*carryServer) map[string]bool {
	if !slices.ContainsFunc(servers, func(srv *carryServer) bool { return !srv.InHead }) {
		return nil
	}
	out := make(map[string]bool, len(run.retiresOf[r.id]))
	for _, q := range run.retiresOf[r.id] {
		out[q.id] = run.actedUnderHead(q, r) || run.mayHaveActedUnderHead(q, r)
	}
	return out
}

func (run *carryRun) actedUnderHead(q, target *Record) bool {
	return slices.ContainsFunc(run.headServers, func(srv *carryServer) bool {
		s := srv.headScope()
		return q.rev.appliesTo(s.g.Tenant, s.g.Server) && s.retireActs(s.counted(q), target)
	})
}

// mayHaveActedUnderHead reports whether the retire of q that names target could have acted on a server of head whose
// document the caller lacks. The verdict there is unknown, and a skip is the safe one, since a carry never gives back what
// the owner may have ended.
func (run *carryRun) mayHaveActedUnderHead(q, target *Record) bool {
	return slices.ContainsFunc(run.blindHead, func(srv *carryServer) bool {
		return q.rev.appliesTo(run.in.Change.Tenant, srv.Name) && target.rev.appliesTo(run.in.Change.Tenant, srv.Name) &&
			run.head.retires(run.head.counted(q), target)
	})
}

func (run *carryRun) keptByNext(q, target *Record, srv *carryServer) bool {
	return run.listed[q.id] && target.rev.Retire.Len() == 0 && srv.nextScope().holds(q.rev, q.items, 1)
}

func (p *pricedScope) retireActs(q, target *Record) bool {
	return target.rev.appliesTo(p.g.Tenant, p.g.Server) && p.retires(q, target)
}

// retires reports whether a retire in q, which p has counted, ends target wherever it applies: q is supported and q's
// signatures are the price of the target.
func (p *pricedScope) retires(q, target *Record) bool {
	return !q.refused && p.retiredBy(target, sig8(q.signers))
}

func (s scope) acts(r *Record, it item) bool {
	if r.signers == 0 {
		return false
	}
	_, err := s.check(r.rev.Role, it)
	return err == nil && s.nowAdmin(r, it) == ""
}

func (run *carryRun) entryVerdict(gated bool, judged []judgedServer, sets serverSets, r, asOne *Record, i int, it item) EntryVerdict {
	v := EntryVerdict{Target: r.rev.Add.At(i), Counts: run.in.Clock.IsZero() || !it.expired(run.in.Clock)}
	if !v.Counts {
		v.Verdict = refused(gated, ReasonExpired)
		return v
	}
	v.Verdict = decide(gated, judged, sets, func(ls judgedServer) serverResult {
		var o serverResult
		if ls.head != nil {
			if o.acted = ls.srv.headScope().acts(ls.head, it); !o.acted {
				o.refusal = ReasonDidNotAct
				return o
			}
		}
		next := ls.srv.nextScope()
		if next.nowAdmin(asOne, it) != "" {
			o.refusal = ReasonRenderSkips
		} else if _, err := next.check("owner", it); err != nil {
			o.refusal = ReasonOwnerRow
		}
		return o
	})
	return v
}

func (run *carryRun) retireVerdict(gated bool, judged []judgedServer, sets serverSets, target string) RetireVerdict {
	t := run.byID[target]
	v := RetireVerdict{Target: target, Served: t != nil}
	if t == nil {
		v.Verdict = refused(gated, ReasonTargetNotServed)
		return v
	}
	reached := slices.DeleteFunc(slices.Clone(judged), func(ls judgedServer) bool {
		return !t.rev.appliesTo(ls.srv.Next.Tenant, ls.srv.Name)
	})
	if len(reached) != len(judged) {
		sets = serverSetsOf(reached)
	}
	v.Verdict = decide(gated, reached, sets, func(ls judgedServer) serverResult {
		if ls.head == nil {
			// Nothing acted here under head, so the carried retire, which has 1 signature, must meet the price of its target
			// by next's document, and a target that holds a retire has none.
			if !ls.srv.nextScope().retiredBy(t, 1) {
				return serverResult{refusal: ReasonDidNotAct}
			}
			return serverResult{}
		}
		if acted := ls.srv.headScope().retireActs(ls.head, t); !acted {
			return serverResult{refusal: ReasonDidNotAct}
		}
		return serverResult{acted: true}
	})
	return v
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
func decide(gated bool, judged []judgedServer, sets serverSets, on func(judgedServer) serverResult) Verdict {
	var v Verdict
	var acted []string
	refusal, at := ReasonNone, ""
	for _, ls := range judged {
		o := on(ls)
		if o.acted && !ls.skipped {
			acted = append(acted, ls.srv.Name)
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
	return v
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
