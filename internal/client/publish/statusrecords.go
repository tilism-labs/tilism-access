package publish

import (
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
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// behindShown is 405 seconds, 3 times [enrol.MaxReportAge] (135), from which a host that has not passed shows that it stayed
	// behind and not only that it has not caught up.
	behindShown = 3 * enrol.MaxReportAge
	// maxIDOnly is the most records that 1 host keeps by their ID alone, past its rooms. It is a number of its own, not the host
	// total that it equals ([bundle.MaxHostRecords]).
	maxIDOnly = 7_500
)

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
	cantRooms    = "the records that you have seen fill a room of its revocations"
	cantIDs      = "more records than it may hold are listed past its rooms"
	cantBound    = "the records that you have seen are more than this device keeps"
	cantJudge    = "the records that you have seen could not be judged under its access rules"
	cantKeep     = "this device could not keep what this check of it found"
)

// keptIntake is step 3's kept set of the tenant across the passes of 1 run, so that every pass counts a record by the same
// signatures ([keptIntake.take]), shows what it lacks by the same rule ([lackedBy]) and is held to the same bound
// ([keptIntake.bound]).
type keptIntake struct {
	set        *kept.Set
	changed    bool
	verifier   sigdoc.Verifier
	tenant     string
	counted    map[string]bool
	fresh      map[string]bool
	revs       map[string]bundle.Revocation
	reportKeys map[string]string
}

func newKeptIntake(set *kept.Set, v sigdoc.Verifier, tenant string, reportKeys map[string]string) keptIntake {
	return keptIntake{
		set: set, verifier: v, tenant: tenant, counted: map[string]bool{}, fresh: map[string]bool{}, revs: map[string]bundle.Revocation{},
		reportKeys: reportKeys,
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
	keepFailed bool
}

func newRecordsCheck(set *kept.Set, v sigdoc.Verifier, service *svc.Service, tenant string, read coordinator.Signer, listCap int, now time.Time, clock func() time.Time, keyDocs map[string]*hosts.KeptKeyDoc) *recordsCheck {
	return &recordsCheck{
		keptIntake: newKeptIntake(set, v, tenant, reportKeysOf(keyDocs)), service: service, read: read, listCap: listCap, now: now, clock: clock,
		docs: map[string]bundle.Grants{}, judged: map[string]bool{},
	}
}

func (rc *recordsCheck) readKeyDoc(name string, doc *hosts.KeptKeyDoc) {
	delete(rc.reportKeys, name)
	maps.Copy(rc.reportKeys, reportKeysOf(map[string]*hosts.KeptKeyDoc{name: doc}))
}

type hostRun struct {
	name          string
	g             bundle.Grants
	before, after hostreport.AppliedReport
	credited      map[string]bool
	past          map[string]bool
}

// judge checks the host called name, whose report before verified and is fresh. info, unlike looks, never makes the line need a
// look.
func (rc *recordsCheck) judge(ctx context.Context, f statusRead, name string, read enrol.KeyDocRead, before hostreport.AppliedReport) (looks, info []enrol.Finding) {
	if rc.set == nil {
		return nil, []enrol.Finding{enrol.RecordsCantRun(cantKept)}
	}
	rc.judged[name] = true
	lacked := rc.lackedSince(name, before)
	h := &hostRun{name: name, before: before, credited: map[string]bool{}, past: map[string]bool{}}
	withheld, why := rc.run(ctx, f, h, read)
	passed := why == "" && rc.passes(h)
	if why != "" {
		info = append(info, enrol.RecordsCantRun(why))
	}
	behind, notYet := rc.behind(name, passed)
	return append(withheldFindings(lacked, withheld), behind...), append(info, notYet...)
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
// completed and a report after it verified, even when the rooms are past their bound, so that a flood doesn't turn a withholding
// into a host that is behind.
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
	if why = rc.rooms(h); why == "" && rc.set.PastBound(h.name) {
		why = cantBound
	}
	return withheld, why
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

// take is step 3's intake of e: only a copy that the host would accept ([keptIntake.accepted]) is credited, and only such a
// copy of a scope for 1 of hosts is kept. An error is a signature check that did not run to a verdict.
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
		rec = kept.Record{ID: id, Scope: c.rev.Scope, Posted: prev.Posted, Namespace: c.ns, Object: e.GetObject(), Lacked: prev.Lacked}
	}
	keys := withKeys(rec.Keys, c.signers)
	if had && prev.Whole() && len(keys) == len(prev.Keys) {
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

// rooms is step 3's bound of h's kept records by each role's safety net room ([bundle.SafetyNetRoom]). Records kept before this
// run take room first and then this run's, each in ID order, so that a flood never displaces a record that was there.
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
	slices.SortStableFunc(whole, func(a, b kept.Record) int { return boolOrder(in.fresh[a.ID], in.fresh[b.ID]) })
	type fill struct{ records, bytes int }
	filled := map[string]fill{}
	for _, r := range whole {
		rev, ok := in.rev(r)
		if !ok || bundle.Spent(rev, mark) || retired[r.ID] || len(bundle.RoleKeys(h.g, rev.Role)) == 0 {
			continue
		}
		_, records, size := bundle.SafetyNetRoom(rev.Role)
		if rev.Role == "owner" {
			records, size = 2*records, 2*size
		}
		at := filled[rev.Role]
		if at.records+1 > records || at.bytes+len(r.Object) > size {
			h.past[r.ID] = true
			continue
		}
		filled[rev.Role] = fill{at.records + 1, at.bytes + len(r.Object)}
		in.counted[r.ID] = true
	}
	if len(h.past) == 0 {
		return ""
	}
	if !in.byID(h) {
		return cantIDs
	}
	return cantRooms
}

// byID keeps by its ID each record past a room of h that no host of this run counts and that this device did not post, and
// reports whether h's records kept by their ID fit [maxIDOnly].
func (in *keptIntake) byID(h *hostRun) bool {
	for id := range h.past {
		r, _ := in.set.Get(id)
		if r.Posted || in.counted[id] {
			continue
		}
		rev, _ := in.rev(r)
		in.set.Put(kept.Record{ID: id, Scope: r.Scope, Spends: kept.SpendsOf(rev), Lacked: r.Lacked}, []string{h.name})
		in.changed = true
	}
	byID := slices.DeleteFunc(in.set.Of(h.name), func(r kept.Record) bool { return r.Whole() })
	slices.SortStableFunc(byID, func(a, b kept.Record) int { return boolOrder(in.fresh[a.ID], in.fresh[b.ID]) })
	for i, r := range byID {
		if i >= maxIDOnly && in.fresh[r.ID] {
			in.set.Drop(r.ID)
		}
	}
	return len(byID) <= maxIDOnly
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

func (rc *recordsCheck) setHost(name string, h kept.Host) {
	rc.set.SetHost(name, h)
	rc.changed = true
}

// keep writes the kept set under the run's second hold: it holds the set to step 3's bound for head's servers, prunes it and
// saves it when the run changed it. A run that read no kept set writes nothing, so a file that [kept.Load] refused stays as it
// is.
func (rc *recordsCheck) keep(owner string, head policydoc.Doc) error {
	if rc == nil || rc.set == nil {
		return nil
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
	rc.bound(grants)
	rc.prune(serversOf(grants))
	if !rc.changed {
		return nil
	}
	return kept.Save(owner, rc.set)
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

// prune drops each kept record that the latest counted mark of every host of its scope spends. A host with no such mark
// spends nothing.
func (rc *recordsCheck) prune(servers []string) {
	for _, r := range rc.set.All() {
		hosts := servers
		if host, ok := strings.CutPrefix(r.Scope, names.ScopeServerPrefix); ok {
			hosts = []string{host}
		}
		if len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h string) bool {
			m := rc.mark(h)
			return m == 0 || !rc.spent(r, time.Unix(int64(m), 0)) //nolint:gosec // G115: the decoder holds a mark to 2^53-1
		}) {
			rc.set.Drop(r.ID)
			rc.changed = true
		}
	}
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

func withKeys(lines []string, add []ssh.PublicKey) []string {
	out := slices.Clone(lines)
	for _, k := range add {
		if !slices.ContainsFunc(out, func(line string) bool { return names.LineIsKey(line, k) }) {
			out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
		}
	}
	return out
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
