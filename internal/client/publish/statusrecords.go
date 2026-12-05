package publish

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// behindShown is 405 seconds, 3 times [enrol.MaxReportAge] (135), from which a host that has not passed shows that it stayed
// behind and not only that it has not caught up.
const behindShown = 3 * enrol.MaxReportAge

// The words of a check that can't run are this device's own, because no word of the coordination service may reach them.
const (
	cantKept     = "the records that this device has seen can't be read"
	cantNone     = "it has applied no access rules to count them by"
	cantDocument = "the coordination service does not give the access rules that its report names"
	cantList     = "the coordination service's list of its records could not be read in ascending order"
	cantFlood    = "the coordination service lists more records for it than a host holds"
	cantAfter    = "its report could not be read again after its records were listed"
	cantMoved    = "it applied other access rules while its records were listed"
	cantVerify   = "a signature on a listed record could not be checked"
	cantPosted   = "the revocations that you posted fill the room that this device keeps them in"
	cantJudge    = "the records that you have seen could not be judged under its access rules"
	cantKeep     = "this device could not keep what this check of it found"
	cantQueued   = "the records that you posted and that this device holds to add to those that it checks by can't be read"
)

// keptIntake is step 3's kept set of the tenant across the passes of 1 run, so that every pass counts a record by the same
// signatures ([keptIntake.take]), shows what it lacks by the same rule ([lackedBy]) and is held to the same bound
// ([keptIntake.bound]).
type keptIntake struct {
	set        *kept.Set
	changed    bool
	verifier   sigdoc.Verifier
	tenant     string
	servers    []string
	head       kept.HeadKeys
	counted    map[string]bool
	fresh      map[string]bool
	revs       map[string]bundle.Revocation
	reportKeys map[string]string
}

func newKeptIntake(set *kept.Set, v sigdoc.Verifier, tenant string, servers []string, head kept.HeadKeys, reportKeys map[string]string) keptIntake {
	return keptIntake{
		set: set, verifier: v, tenant: tenant, servers: servers, head: head, counted: map[string]bool{}, fresh: map[string]bool{},
		revs: map[string]bundle.Revocation{}, reportKeys: reportKeys,
	}
}

// reportKeysOf is the report key that each of docs names, by host. A document that does not read names none, so no mark of
// its host counts.
func reportKeysOf(docs map[string]*hosts.KeptKeyDoc) map[string]string {
	out := make(map[string]string, len(docs))
	for host, doc := range docs {
		if doc == nil {
			continue
		}
		if d, err := hostreport.DecodeKeyDoc([]byte(doc.Doc)); err == nil {
			out[host] = d.Key
		}
	}
	return out
}

// mark is the latest counting mark of the host called name, in Unix seconds, or 0 when its report key is not that of the host
// key document this device holds now. A host rebuilt under its name thus spends nothing by its old key's mark.
func (in *keptIntake) mark(name string) uint64 {
	h := in.set.Host(name)
	if h.Key == "" || h.Key != in.reportKeys[name] {
		return 0
	}
	return h.Mark
}

// recordsCheck is the check of 1 status run over every host it reads. set is nil when the kept set can't be read, and then
// nothing is judged or kept.
type recordsCheck struct {
	keptIntake
	service    *svc.Service
	read       coordinator.Signer
	listCap    int
	now        time.Time
	clock      func() time.Time
	docs       map[string]bundle.Grants
	judged     map[string]bool
	readDocs   map[string]*hosts.KeptKeyDoc
	keepFailed bool
	queue      keepQueue
}

func newRecordsCheck(set *kept.Set, v sigdoc.Verifier, service *svc.Service, tenant string, head policydoc.Doc, read coordinator.Signer, listCap int, now time.Time, clock func() time.Time, keyDocs map[string]*hosts.KeptKeyDoc) *recordsCheck {
	return &recordsCheck{
		keptIntake: newKeptIntake(set, v, tenant, hostNames(head), headKeys{head}, reportKeysOf(keyDocs)), service: service, read: read, listCap: listCap, now: now, clock: clock,
		docs: map[string]bundle.Grants{}, judged: map[string]bool{}, readDocs: map[string]*hosts.KeptKeyDoc{},
	}
}

// readKeyDoc notes that the run's read of the host called name verified doc. Its report key counts for the run's marks only
// when the guard of status's keep lets it ([keepsUnderReads]), because a document that the guard refuses may be one that a key
// the owner is dropping signed.
func (rc *recordsCheck) readKeyDoc(name string, doc *hosts.KeptKeyDoc) {
	rc.readDocs[name] = doc
}

type hostRun struct {
	name          string
	g             bundle.Grants
	before, after hostreport.AppliedReport
	credited      map[string]bool
	past          map[string]bool
	pastPools     map[kept.Pool]bool
	keptPast      map[string]bool
}

func newHostRun(name string, g bundle.Grants, before hostreport.AppliedReport) *hostRun {
	return &hostRun{
		name: name, g: g, before: before, credited: map[string]bool{}, past: map[string]bool{}, pastPools: map[kept.Pool]bool{},
		keptPast: map[string]bool{},
	}
}

// judge checks the host called name, whose report before verified and is fresh; info, unlike looks, never makes the line need a
// look. A keep queue that did not read leaves the host unable to pass, because the set may lack a record of its scope that this
// device posted.
func (rc *recordsCheck) judge(ctx context.Context, f statusRead, name string, read enrol.KeyDocRead, before hostreport.AppliedReport) (looks, info []enrol.Finding) {
	if rc.set == nil {
		return nil, []enrol.Finding{enrol.RecordsCantRun(cantKept)}
	}
	rc.judged[name] = true
	lacked := rc.lackedSince(name, before)
	h := newHostRun(name, bundle.Grants{}, before)
	withheld, why := rc.run(ctx, f, h, read)
	over, full := rc.pastRoom(h)
	passed := why == "" && !rc.queue.unread && len(over) == 0 && len(full) == 0 && rc.passes(h)
	if why != "" {
		info = append(info, enrol.RecordsCantRun(why))
	}
	if rc.queue.unread {
		info = append(info, enrol.RecordsCantRun(cantQueued))
	}
	info = append(info, full...)
	behind, notYet := rc.behind(name, passed)
	looks = append(withheldFindings(lacked, withheld), over...)
	return append(looks, behind...), append(info, notYet...)
}

// pastRoom is the 1 owner of what step 3 says of h's rooms and pools: looks for each pool whose records a listing took past a
// room of h, and info for each pool that the set's stubs or over marks fill past its bound. Both stand whatever the run could
// read, because the set's stubs and marks are what earlier listings showed.
func (rc *recordsCheck) pastRoom(h *hostRun) (looks, info []enrol.Finding) {
	evidence, filled := rc.set.PastRoom(h.name)
	pools := maps.Clone(h.pastPools)
	for _, p := range evidence {
		pools[p] = true
	}
	for _, p := range slices.Sorted(maps.Keys(pools)) {
		looks = append(looks, enrol.ListsPastRoom(string(p)))
	}
	for _, f := range filled {
		info = append(info, enrol.RecordsCantRun(filledWhy(f)))
	}
	return looks, info
}

// filledWhy is why a host's check can't run while f's stubs or over mark stand. For the narrowing pool it says as a fact, and
// not as misconduct, that the service lists more narrowing records than this device keeps.
func filledWhy(f kept.Filled) string {
	if f.Pool == kept.PoolPosted {
		return cantPosted
	}
	why, out := "the "+string(f.Pool)+" records that you have seen fill the room that this device keeps them in", "until a policy drops the keys that signed them"
	if f.Pool == kept.PoolNarrowing {
		why, out = "the coordination service lists more narrowing records than this device keeps", "until a policy rotates or drops the narrowing key"
	}
	if !f.Over {
		out += " or every host's mark spends them"
	}
	return why + ", " + out
}

func (rc *recordsCheck) lackedSince(name string, report hostreport.AppliedReport) []kept.Record {
	lacked := rc.withheld(rc.set.Pending(name), markOf(report))
	if rc.set.MarkJudged(name) {
		rc.changed = true
	}
	return lacked
}

func withheldFindings(lists ...[]kept.Record) []enrol.Finding {
	ids := map[string]bool{}
	for _, l := range lists {
		for _, r := range l {
			ids[r.ID] = true
		}
	}
	out := make([]enrol.Finding, 0, len(ids))
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		out = append(out, enrol.RecordWithheld(id))
	}
	return out
}

// missed is a run of the host called name that can't run because its report did not verify or is not fresh, which its line
// already says, so it adds no line and only runs the clock.
func (rc *recordsCheck) missed(name string) {
	if rc.set != nil {
		rc.behind(name, false)
	}
}

// run is steps 1 to 4 for h, and why is why the check can't run, or "" when it can. Step 4's findings come whenever the pass
// completed and a report after it verified, even when a room is past its bound, so that a flood doesn't hide a withholding.
func (rc *recordsCheck) run(ctx context.Context, f statusRead, h *hostRun, read enrol.KeyDocRead) (withheld []kept.Record, why string) {
	if h.before.Hash == "" {
		return nil, cantNone
	}
	g, ok := f.hostDocument(ctx, h.name, h.before.Hash)
	if !ok {
		return nil, cantDocument
	}
	h.g, rc.docs[h.name] = g, g
	listed, err := rc.pass(ctx, h.name)
	switch {
	case errors.Is(err, errListPastHostTotal):
		return nil, cantFlood
	case err != nil:
		return nil, cantList
	}
	var key string
	if h.after, key, why = rc.reportAfter(ctx, h.before, read); why != "" {
		return nil, why
	}
	if err := rc.intake(ctx, h, listed); err != nil {
		return nil, cantVerify
	}
	withheld = rc.withheld(lackedBy(rc.set.Of(h.name), h.credited, docRole(h.g)), markOf(h.after))
	rc.noteMark(h.name, key, h.after.TimeMark)
	return withheld, rc.rooms(h)
}

func (f statusRead) hostDocument(ctx context.Context, name, hash string) (bundle.Grants, bool) {
	if served, ok := f.served[name]; ok && served.head.Hash == hash {
		return served.head.Grants, true
	}
	_, g, err := f.reader.documentAt(ctx, name, hash)
	return g, err == nil
}

func (rc *recordsCheck) pass(ctx context.Context, name string) ([]*commonv1.Entry, error) {
	var out []*commonv1.Entry
	for e, err := range listedEntries(ctx, rc.service, rc.tenant, rc.read, name, rc.listCap) {
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// reportAfter reads the host's report after the list, which must verify, be fresh, name the document that the report before it
// named, and carry a mark no lower, because step 3's bound was judged under that document and a host's mark never falls. key
// is the report key it verified under, and why is "" when it does.
func (rc *recordsCheck) reportAfter(ctx context.Context, before hostreport.AppliedReport, read enrol.KeyDocRead) (after hostreport.AppliedReport, key, why string) {
	after, doc, err := enrol.ReadReport(ctx, read)
	if err != nil || enrol.Fresh(after, rc.clock()) != nil {
		return hostreport.AppliedReport{}, "", cantAfter
	}
	keyDoc, err := hostreport.DecodeKeyDoc([]byte(doc.Doc))
	switch {
	case err != nil:
		return hostreport.AppliedReport{}, "", cantAfter
	case after.Hash != before.Hash || after.TimeMark < before.TimeMark:
		return hostreport.AppliedReport{}, "", cantMoved
	}
	return after, keyDoc.Key, ""
}

// intake takes each listed copy of the pass of h by [keptIntake.take] under the keys of its role in h's document. An error
// is a signature check that did not run to a verdict.
func (rc *recordsCheck) intake(ctx context.Context, h *hostRun, listed []*commonv1.Entry) error {
	for _, e := range listed {
		id, credited, err := rc.take(ctx, e, docRole(h.g), []string{h.name})
		if err != nil {
			return err
		}
		h.credited[id] = credited
	}
	return nil
}

func docRole(g bundle.Grants) func(ns string) []ssh.PublicKey {
	return func(ns string) []ssh.PublicKey {
		keys, _ := bundle.NamespaceKeys(g, ns)
		return keys
	}
}

type acceptedCopy struct {
	ns      string
	rev     bundle.Revocation
	signers []ssh.PublicKey
}

// accepted is the 1 owner of whether a host whose document gives role's keys would accept e: its signatures name 1 namespace, at
// least 1 verifies under a key of that namespace's role, and its bytes parse there as a record of the tenant. Any other copy
// gives step 4 no credit, and an error is a signature check that did not run to a verdict.
func (in *keptIntake) accepted(ctx context.Context, e *commonv1.Entry, role func(ns string) []ssh.PublicKey) (acceptedCopy, bool, error) {
	ns, ok := namespaceOf(e)
	if oneNamespace := sameNamespace(e) == nil; !ok || !oneNamespace {
		return acceptedCopy{}, false, nil
	}
	raw, keys := e.GetObject(), role(ns)
	signers, err := verifiedSigners(ctx, in.verifier, &commonv1.Entry{Object: raw, Sigs: entrySigs(ns, raw, e.GetSigs(), keys)}, ns, keys)
	if err != nil || len(signers) == 0 {
		return acceptedCopy{}, false, err
	}
	k, readErr := bundle.KeptOf(bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Load: func() ([]byte, error) { return raw, nil }})
	if parses := readErr == nil; !parses || k.Rev.Tenant != in.tenant {
		return acceptedCopy{}, false, nil
	}
	return acceptedCopy{ns: ns, rev: k.Rev, signers: signers}, true, nil
}

// take is step 3's intake of e: only a copy that the host would accept ([keptIntake.accepted]) is credited, and a spent copy is
// credited and not kept, so that a replay of spent records takes no room from a record that counts. An error is a signature check
// that did not run to a verdict.
func (in *keptIntake) take(ctx context.Context, e *commonv1.Entry, role func(ns string) []ssh.PublicKey, hosts []string) (id string, credited bool, err error) {
	id = bundle.RecordID(e.GetObject())
	c, ok, err := in.accepted(ctx, e, role)
	if !ok || err != nil {
		return id, false, err
	}
	in.revs[id] = c.rev
	prev, had := in.set.Get(id)
	rec := prev
	if !had || !prev.Whole() {
		// A stub keeps the keys that verified on its earlier copies, so that a copy that fewer keys sign can't leave it to a head
		// that drops those few.
		rec = kept.Record{ID: id, Scope: c.rev.Scope, Posted: prev.Posted, Namespace: c.ns, Keys: prev.Keys, Object: e.GetObject(), Lacked: prev.Lacked}
	}
	if in.spentEverywhere(rec) {
		return id, true, nil
	}
	keys := withKeys(rec.Keys, c.signers, func(line string) bool { return in.head.Signs(c.ns, line) })
	if had && prev.Whole() && slices.Equal(keys, prev.Keys) {
		return id, true, nil
	}
	rec.Keys = keys
	if in.set.Put(rec, hosts) && !had {
		in.fresh[id] = true
	}
	in.changed = true
	return id, true, nil
}

// lackedBy returns each of recs that a host whose document gives role's keys counts and that the pass listed no accepted copy
// of. It reuses recs, the caller's own slice.
func lackedBy(recs []kept.Record, credited map[string]bool, role func(ns string) []ssh.PublicKey) []kept.Record {
	return slices.DeleteFunc(recs, func(r kept.Record) bool { return credited[r.ID] || !countedUnder(r, role) })
}

// countedUnder reports whether a host whose document gives role's keys counts r: by a key of its role whose signature verified
// on a listed copy. A record kept by its ID, and one this device posted that no list has shown yet, count, so that neither is
// passed over.
func countedUnder(r kept.Record, role func(ns string) []ssh.PublicKey) bool {
	if !r.Whole() || (r.Posted && len(r.Keys) == 0) {
		return true
	}
	keys := role(r.Namespace)
	return slices.ContainsFunc(keysOf(r.Keys), func(k ssh.PublicKey) bool { return slices.ContainsFunc(keys, sameKeyAs(k)) })
}

// withheld is each of lacked that mark, of the first verified report after the pass, does not spend. The coordinator deletes a
// record only once each host's mark spends it, so an honest list lacks no other kept record.
func (in *keptIntake) withheld(lacked []kept.Record, mark time.Time) []kept.Record {
	return slices.DeleteFunc(lacked, func(r kept.Record) bool { return in.spent(r, mark) })
}

// rooms is step 3's bound of h's kept records by each role's safety net room ([roomFill]). Records that h's pass listed take
// room first, those kept before this run and then this run's, each in ID order, so that a flood never displaces a record that
// was there. Only a listed record past a room is evidence; one that only the kept set takes past a room is not.
func (in *keptIntake) rooms(h *hostRun) string {
	mark := markOf(h.before)
	whole := slices.DeleteFunc(in.set.Of(h.name), func(r kept.Record) bool { return !r.Whole() })
	set, err := bundle.DigestOf(h.g, storedSeq(storedAll(whole)), mark)
	if err != nil {
		return cantJudge
	}
	retired := map[string]bool{}
	for id := range set.Retired() {
		retired[id] = true
	}
	slices.SortStableFunc(whole, func(a, b kept.Record) int {
		return cmp.Or(boolOrder(!h.credited[a.ID], !h.credited[b.ID]), boolOrder(in.fresh[a.ID], in.fresh[b.ID]))
	})
	listing, all := roomFill{}, roomFill{}
	for _, r := range whole {
		rev, ok := in.rev(r)
		if !ok || bundle.Spent(rev, mark) || retired[r.ID] || len(bundle.RoleKeys(h.g, rev.Role)) == 0 {
			continue
		}
		if h.credited[r.ID] && !listing.take(rev.Role, len(r.Object)) {
			h.past[r.ID] = true
			h.pastPools[kept.ListedPool(r.Namespace)] = true
			continue
		}
		if !all.take(rev.Role, len(r.Object)) {
			h.keptPast[r.ID] = true
			continue
		}
		in.counted[r.ID] = true
	}
	in.byID(h)
	return ""
}

// roomFill is the records and bytes that each role has taken of its safety net room on 1 host, with the 2 owner rooms taken
// together, because which of them a record is in this device can't know.
type roomFill map[string]struct{ records, bytes int }

func (f roomFill) take(role string, size int) bool {
	_, records, bytes := bundle.SafetyNetRoom(role)
	if role == "owner" {
		records, bytes = 2*records, 2*bytes
	}
	at := f[role]
	if at.records+1 > records || at.bytes+size > bytes {
		return false
	}
	at.records, at.bytes = at.records+1, at.bytes+size
	f[role] = at
	return true
}

// byID keeps as its stub each record past a room of h that no host of this run counts and that this device did not post, those
// kept before this run first. A stub that its stub room has no room for leaves the record whole and sets its pool's over mark
// ([kept.Set.Stub]).
func (in *keptIntake) byID(h *hostRun) {
	for _, past := range []struct {
		ids      map[string]bool
		evidence bool
	}{{h.past, true}, {h.keptPast, false}} {
		ids := slices.Sorted(maps.Keys(past.ids))
		slices.SortStableFunc(ids, func(a, b string) int { return boolOrder(in.fresh[a], in.fresh[b]) })
		for _, id := range ids {
			if in.counted[id] {
				continue
			}
			if r, _ := in.set.Get(id); !r.Posted {
				in.set.Stub(id, past.evidence)
				in.changed = true
			}
		}
	}
}

// passes is step 5: the host passes when the records digest over its whole kept records, with its document and the mark of
// the report after the list, equals that report's `records` and `records_count`.
func (rc *recordsCheck) passes(h *hostRun) bool {
	whole := slices.DeleteFunc(rc.set.Of(h.name), func(r kept.Record) bool { return !r.Whole() })
	set, err := bundle.DigestOf(h.g, storedSeq(storedAll(whole)), markOf(h.after))
	return err == nil && set.Digest() == h.after.Records && uint64(set.Len()) == h.after.RecordsCount //nolint:gosec // G115: a count is not negative
}

// behind is the clock of a host called name: a pass ends it, and any other run starts it when it is not running. From
// [behindShown] the host has 1 finding that it stayed behind, and before that 1 information line that it has not caught up.
func (rc *recordsCheck) behind(name string, passed bool) (looks, info []enrol.Finding) {
	h := rc.set.Host(name)
	if passed {
		if h.Behind != 0 {
			h.Behind = 0
			rc.setHost(name, h)
		}
		return nil, nil
	}
	if h.Behind == 0 {
		h.Behind = rc.now.Unix()
		rc.setHost(name, h)
	}
	if since := rc.now.Sub(time.Unix(h.Behind, 0)); since >= behindShown {
		return []enrol.Finding{enrol.StayedBehind(span(since))}, nil
	}
	return nil, []enrol.Finding{enrol.NotCaughtUp()}
}

// noteMark keeps mark, of a report of the host called name that verified under key, as the host's latest. A mark belongs to the
// key that signed it, so a host rebuilt under its name starts over and an earlier install's mark spends nothing the new one
// holds.
func (rc *recordsCheck) noteMark(name, key string, mark uint64) {
	was := rc.set.Host(name)
	h := was
	if h.Key != key {
		h.Key, h.Mark = key, 0
	}
	if h.Mark = max(h.Mark, mark); h != was {
		rc.setHost(name, h)
	}
}

func (rc *recordsCheck) before(name string, doc *hosts.KeptKeyDoc, report hostreport.AppliedReport) {
	if rc.set == nil {
		return
	}
	if key, ok := reportKeysOf(map[string]*hosts.KeptKeyDoc{name: doc})[name]; ok {
		rc.noteMark(name, key, report.TimeMark)
	}
}

// spendFirst prunes the kept set by the marks of the reports read before every list, before the run takes in any list, so
// that no pool takes in a listed record beside records that a report of the same run spends. A document that the run reads
// first spends nothing until the keep's guard keeps it.
func (rc *recordsCheck) spendFirst() {
	if rc.set != nil {
		rc.prune()
	}
}

func (rc *recordsCheck) setHost(name string, h kept.Host) {
	rc.set.SetHost(name, h)
	rc.changed = true
}

// keep holds the kept set to step 3's bound and prunes it again after [recordsCheck.spendFirst], because a list may show again
// a record that a mark already spends. Only when docsKept does a read document's report key decide whose marks count. A run
// that read no kept set writes nothing, so a file that [kept.Load] refused stays as it is.
func (rc *recordsCheck) keep(owner string, head policydoc.Doc, docsKept bool) error {
	if rc == nil || rc.set == nil {
		return nil
	}
	for name, doc := range rc.readDocs {
		read, ok := reportKeysOf(map[string]*hosts.KeptKeyDoc{name: doc})[name]
		switch {
		case docsKept && ok:
			rc.reportKeys[name] = read
		case docsKept || read != rc.reportKeys[name]:
			delete(rc.reportKeys, name)
		}
	}
	grants, err := policy.HeadGrants(head)
	if err != nil {
		return err
	}
	for i, g := range grants {
		if judged, ok := rc.docs[g.Server]; ok {
			grants[i].Grants = judged
		}
	}
	rc.bound(head, grants)
	rc.prune()
	if !rc.changed {
		return nil
	}
	return kept.Save(owner, rc.set)
}

func (rc *recordsCheck) keptQueue() []string {
	if rc == nil || rc.set == nil {
		return nil
	}
	return rc.queue.ids
}

// unkept marks each host that the run judged as one that can't be checked, because what its check found is not kept. The next run
// judges it again by the set as it was.
func (rc *recordsCheck) unkept(lines []ServerLine) {
	if rc == nil || !rc.keepFailed {
		return
	}
	for i := range lines {
		if rc.judged[lines[i].Name] {
			lines[i].inform(enrol.RecordsCantRun(cantKeep))
		}
	}
}

func serversOf(grants []policy.HostGrants) []string {
	out := make([]string, len(grants))
	for i, g := range grants {
		out[i] = g.Server
	}
	return out
}

func (in *keptIntake) prune() {
	for _, r := range in.set.All() {
		if in.spentEverywhere(r) {
			in.set.Drop(r.ID)
			in.changed = true
		}
	}
}

// spentEverywhere reports whether the latest mark that counts ([keptIntake.mark]) of every host of r's scope spends r. A
// host with no such mark spends nothing, and a record of the tenant under a head of no server is never spent.
func (in *keptIntake) spentEverywhere(r kept.Record) bool {
	hosts := in.servers
	if host, ok := strings.CutPrefix(r.Scope, names.ScopeServerPrefix); ok {
		hosts = []string{host}
	}
	return len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h string) bool {
		m := in.mark(h)
		return m == 0 || !in.spent(r, time.Unix(int64(m), 0)) //nolint:gosec // G115: the decoder holds a mark to 2^53-1
	})
}

// spent reports whether mark spends r ([bundle.Spent]). A record kept by its ID that has no Spends is never spent.
func (in *keptIntake) spent(r kept.Record, mark time.Time) bool {
	if !r.Whole() {
		return r.Spends > 0 && bundle.Spent(bundle.Revocation{Add: bundle.NewList(bundle.Target{NotAfter: r.Spends})}, mark)
	}
	rev, ok := in.rev(r)
	return ok && bundle.Spent(rev, mark)
}

func (in *keptIntake) rev(r kept.Record) (bundle.Revocation, bool) {
	if rev, ok := in.revs[r.ID]; ok {
		return rev, true
	}
	k, err := bundle.KeptOf(stored(r))
	if err != nil {
		return bundle.Revocation{}, false
	}
	in.revs[r.ID] = k.Rev
	return k.Rev, true
}

func stored(r kept.Record) bundle.Stored {
	obj := r.Object
	return bundle.Stored{ID: r.ID, Namespace: r.Namespace, Signers: keysOf(r.Keys), Load: func() ([]byte, error) { return obj, nil }}
}

func storedAll(recs []kept.Record) []bundle.Stored {
	out := make([]bundle.Stored, len(recs))
	for i, r := range recs {
		out[i] = stored(r)
	}
	return out
}

func keysOf(lines []string) []ssh.PublicKey {
	out := make([]ssh.PublicKey, 0, len(lines))
	for _, line := range lines {
		if k, err := names.KeyLine(line); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// withKeys is lines with each key of add that it lacks, held to the [sshsig.MaxSignatures] keys that a kept record names. Past
// the bound the lines that inHead reports go first, so the bound cuts a key that the head lists only once no other is left.
func withKeys(lines []string, add []ssh.PublicKey, inHead func(line string) bool) []string {
	all := slices.Clone(lines)
	for _, k := range add {
		if !slices.ContainsFunc(all, func(line string) bool { return names.LineIsKey(line, k) }) {
			all = append(all, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
		}
	}
	if len(all) <= sshsig.MaxSignatures {
		return all
	}
	listed := make(map[string]bool, len(all))
	for _, line := range all {
		listed[line] = inHead(line)
	}
	slices.SortStableFunc(all, func(a, b string) int { return boolOrder(!listed[a], !listed[b]) })
	return all[:sshsig.MaxSignatures]
}

func sameKeyAs(k ssh.PublicKey) func(ssh.PublicKey) bool {
	blob := string(k.Marshal())
	return func(o ssh.PublicKey) bool { return string(o.Marshal()) == blob }
}

func markOf(r hostreport.AppliedReport) time.Time { return time.Unix(int64(r.TimeMark), 0) } //nolint:gosec // G115: the decoder holds a mark to 2^53-1

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}
