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
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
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

// never is a mark past any record's spend, at which [bundle.Spent] is false only for a record that no mark spends.
var never = time.Unix(1<<40, 0)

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
)

// keptIntake is step 3's kept set of the tenant across the passes of 1 run, so that every pass counts a record by the same
// signatures ([keptIntake.take]), shows what it lacks by the same rule ([lackedBy]) and is held to the same rooms
// ([keptIntake.rooms]).
type keptIntake struct {
	set      *kept.Set
	changed  bool
	verifier sigdoc.Verifier
	tenant   string
	counted  map[string]bool
	revs     map[string]bundle.Revocation
}

func newKeptIntake(set *kept.Set, v sigdoc.Verifier, tenant string) keptIntake {
	return keptIntake{set: set, verifier: v, tenant: tenant, counted: map[string]bool{}, revs: map[string]bundle.Revocation{}}
}

// recordsCheck is the check of 1 status run over every host it reads. set is nil when the kept set can't be read, and then
// nothing is judged or kept.
type recordsCheck struct {
	keptIntake
	service *svc.Service
	read    coordinator.Signer
	listCap int
	now     time.Time
}

func newRecordsCheck(set *kept.Set, v sigdoc.Verifier, service *svc.Service, tenant string, read coordinator.Signer, listCap int, now time.Time) *recordsCheck {
	return &recordsCheck{keptIntake: newKeptIntake(set, v, tenant), service: service, read: read, listCap: listCap, now: now}
}

type hostRun struct {
	name          string
	g             bundle.Grants
	before, after hostreport.AppliedReport
	credited      map[string]bool
	fresh         map[string]bool
	past          map[string]bool
}

// judge checks the host called name, whose report before verified and is fresh. info, unlike looks, never makes the line need a
// look.
func (rc *recordsCheck) judge(ctx context.Context, f statusRead, name string, read enrol.KeyDocRead, before hostreport.AppliedReport) (looks, info []enrol.Finding) {
	if rc.set == nil {
		return nil, []enrol.Finding{enrol.RecordsCantRun(cantKept)}
	}
	lacked := rc.lackedSince(name, before)
	h := &hostRun{name: name, before: before, credited: map[string]bool{}, fresh: map[string]bool{}, past: map[string]bool{}}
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
	h.g = g
	listed, err := rc.pass(ctx, h.name)
	switch {
	case errors.Is(err, errListPastHostTotal):
		return nil, cantFlood
	case err != nil:
		return nil, cantList
	}
	if h.after, why = rc.reportAfter(ctx, h.before, read); why != "" {
		return nil, why
	}
	if err := rc.intake(ctx, h, listed); err != nil {
		return nil, cantVerify
	}
	withheld = rc.withheld(lackedBy(rc.set.Of(h.name), h.credited), markOf(h.after))
	rc.noteMark(h.name, h.after.TimeMark)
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
// named, and carry a mark no lower, because step 3's bound was judged under that document and a host's mark never falls. why
// is "" when it does.
func (rc *recordsCheck) reportAfter(ctx context.Context, before hostreport.AppliedReport, read enrol.KeyDocRead) (hostreport.AppliedReport, string) {
	after, _, err := enrol.ReadReport(ctx, read)
	switch {
	case err != nil, enrol.Fresh(after, rc.now) != nil:
		return hostreport.AppliedReport{}, cantAfter
	case after.Hash != before.Hash || after.TimeMark < before.TimeMark:
		return hostreport.AppliedReport{}, cantMoved
	}
	return after, ""
}

// intake takes each listed copy of the pass of h by [keptIntake.take] under the keys of its role in h's document. An error
// is a signature check that did not run to a verdict.
func (rc *recordsCheck) intake(ctx context.Context, h *hostRun, listed []*commonv1.Entry) error {
	role := func(ns string) []ssh.PublicKey {
		keys, _ := bundle.NamespaceKeys(h.g, ns)
		return keys
	}
	for _, e := range listed {
		id, credited, fresh, err := rc.take(ctx, e, role)
		if err != nil {
			return err
		}
		h.credited[id], h.fresh[id] = credited, fresh
	}
	return nil
}

// take is step 3's intake of e, verified only under role's keys and the keys its kept copy verified under, so that a signature
// by any other key, which the coordinator can add, gives no credit. An error is a signature check that did not run to a verdict.
func (in *keptIntake) take(ctx context.Context, e *commonv1.Entry, role func(ns string) []ssh.PublicKey) (id string, credited, fresh bool, err error) {
	id, raw := bundle.RecordID(e.GetObject()), e.GetObject()
	ns, ok := namespaceOf(e)
	if oneNamespace := sameNamespace(e) == nil; !ok || !oneNamespace {
		return id, false, false, nil
	}
	prev, had := in.set.Get(id)
	byRole := role(ns)
	trusted := append(slices.Clone(byRole), keysOf(prev.Keys)...)
	signers, err := verifiedSigners(ctx, in.verifier, &commonv1.Entry{Object: raw, Sigs: entrySigs(ns, raw, e.GetSigs(), trusted)}, ns, trusted)
	if err != nil || len(signers) == 0 {
		return id, false, false, err
	}
	signers = slices.DeleteFunc(signers, func(k ssh.PublicKey) bool { return !slices.ContainsFunc(byRole, sameKeyAs(k)) })
	if len(signers) == 0 {
		return id, true, false, nil
	}
	rec := prev
	if !had || !prev.Whole() {
		k, readErr := bundle.KeptOf(bundle.Stored{ID: id, Namespace: ns, Load: func() ([]byte, error) { return raw, nil }})
		if parses := readErr == nil; !parses || k.Rev.Tenant != in.tenant {
			return id, true, false, nil
		}
		rec = kept.Record{ID: id, Scope: k.Rev.Scope, Namespace: ns, Object: raw, Lacked: prev.Lacked}
		in.revs[id] = k.Rev
		fresh = !had
	}
	keys := withKeys(rec.Keys, signers)
	if had && prev.Whole() && len(keys) == len(prev.Keys) {
		return id, true, false, nil
	}
	rec.Keys = keys
	added := in.set.Put(rec)
	in.changed = true
	return id, true, fresh && added, nil
}

// lackedBy is each of recs, kept records, that a pass completed in ascending ID order listed no credited copy of
// ([keptIntake.take]). recs is the caller's own slice, which it reuses.
func lackedBy(recs []kept.Record, credited map[string]bool) []kept.Record {
	return slices.DeleteFunc(recs, func(r kept.Record) bool { return credited[r.ID] })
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
	slices.SortStableFunc(whole, func(a, b kept.Record) int { return boolOrder(h.fresh[a.ID], h.fresh[b.ID]) })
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
		in.set.Put(kept.Record{ID: id, Scope: r.Scope, Spends: spendsAt(rev), Lacked: r.Lacked})
		in.changed = true
	}
	byID := slices.DeleteFunc(in.set.Of(h.name), func(r kept.Record) bool { return r.Whole() })
	slices.SortStableFunc(byID, func(a, b kept.Record) int { return boolOrder(h.fresh[a.ID], h.fresh[b.ID]) })
	for i, r := range byID {
		if i >= maxIDOnly && h.fresh[r.ID] {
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

// noteMark keeps mark as the latest of the host called name, which a host's marks never lower.
func (rc *recordsCheck) noteMark(name string, mark uint64) {
	if h := rc.set.Host(name); mark > h.Mark {
		h.Mark = mark
		rc.setHost(name, h)
	}
}

func (rc *recordsCheck) setHost(name string, h kept.Host) {
	rc.set.SetHost(name, h)
	rc.changed = true
}

// keep writes the kept set under the run's second hold, pruned by the head's servers. A run that read no kept set, or checked
// no host, writes nothing, so a file that [kept.Load] refused stays as it is.
func (rc *recordsCheck) keep(owner string, servers []string) error {
	if rc == nil || rc.set == nil {
		return nil
	}
	rc.prune(servers)
	if !rc.changed {
		return nil
	}
	return kept.Save(owner, rc.set)
}

// prune drops each kept record that the latest counted mark of every host of its scope spends. A host with no such mark
// spends nothing.
func (rc *recordsCheck) prune(servers []string) {
	if rc.set == nil {
		return
	}
	for _, r := range rc.set.All() {
		hosts := servers
		if host, ok := strings.CutPrefix(r.Scope, names.ScopeServerPrefix); ok {
			hosts = []string{host}
		}
		if len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h string) bool {
			m := rc.set.Host(h).Mark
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

// spendsAt is [kept.Record.Spends] for rev: the latest `not_after` of its entries, or 0 for a record that no mark spends.
func spendsAt(rev bundle.Revocation) int64 {
	if !bundle.Spent(rev, never) {
		return 0
	}
	var latest int64
	for _, t := range rev.Add.All() {
		latest = max(latest, t.NotAfter)
	}
	return latest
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
