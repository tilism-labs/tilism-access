//go:build unix

// Package hostspool is the transport of tlmaccess-apply: what the inbox holds goes to verify, and what apply reports goes to
// the outbox. It decides nothing about an object, which is verify's and the [Sink]'s, and opens no network socket.
package hostspool

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type Checker interface {
	Grants(ctx context.Context, raw []byte, sigs [][]byte, now time.Time) (verify.GrantsVerdict, error)
	Records(ctx context.Context, round []verify.Signed, now, reported time.Time) ([]verify.RecordVerdict, error)
	SyncProof(ctx context.Context, proof, sig []byte, want verify.Expect) (bundle.SyncProof, error)
}

var _ Checker = (*verify.Checker)(nil)

// Sink is what apply does with what verified. Each stage's error is returned from [Transport.Pull] with the others, so
// a sink that fails never stops a later stage.
type Sink interface {
	// Ahead is called once, before the grants stage, with run, which runs the records stage at once and at most once.
	// Apply calls run before a document that must first finish an earlier document's work, so that the round's records
	// never wait behind that work.
	Ahead(run func(context.Context))
	// Grants is called for each grants document that verify decided, in the order that they verified, for every outcome
	// but Deferred. It returns v's own verdict or Deferred when the sink holds an Accepted document back, and an Accepted
	// verdict with no error says that the document applied.
	Grants(ctx context.Context, v verify.GrantsVerdict, s verify.Signed) (verify.Verdict, error)
	// Records returns the error of each record that it could not carry out, at the record's index, and the transport
	// counts those records as failed.
	Records(ctx context.Context, round []verify.Signed, verdicts []verify.RecordVerdict) []error
	// Expect is what the host knows about a sync proof; it is called after Records, only when the inbox held a proof.
	// The sink sets Expect.Now to the host's clock, never to the run's time mark, because the proof's ts is held within
	// [verify.SyncSkew] of that clock.
	Expect(ctx context.Context) (verify.Expect, error)
	// Sync is called for each decided proof: err is nil for a sync, [verify.ErrWithheld] for one that names another
	// head, and [verify.ErrNotSync] for one not for this host, including a host that has applied no grants document.
	Sync(ctx context.Context, proof bundle.SyncProof, err error) error
	// Policy is called once for the second pass with what that pass read and what outbox/policy.json says, and says what
	// policy.json is to say now. An error leaves policy.json as it is, so that sync asks again.
	Policy(ctx context.Context, in PolicyIn) (PolicyOut, error)
	// Requests is called once for the third pass, after the second, with the request files that it read, on which no
	// signature has been checked yet. A sink that signs nothing drops them.
	Requests(items []wire.Envelope)
}

// PolicyIn is what the second pass gives the sink. The version and head of Items are sync's labels, which nothing signs, and
// HeldOK is false when the host has no outbox/policy.json or it does not decode.
type PolicyIn struct {
	Items  []wire.Envelope
	Held   spool.PolicyHeld
	HeldOK bool
}

// PolicyOut is what outbox/policy.json is to say; with Keep false the host follows no policy and the transport removes the
// file. Refused counts the items that the sink refused as a kind, which [Transport.policyPass] adds to the drain's count of
// [spool.RefusedKind].
type PolicyOut struct {
	Held    spool.PolicyHeld
	Keep    bool
	Refused int
}

// Tally counts objects by the outcome of their verdict, and by [Failed] for those that have none or whose verdict the
// sink could not carry out.
type Tally map[verify.Outcome]int

// Fail counts the objects of outcome o as [Failed] instead, for those whose verdict stood but whose action did not
// land.
func (t Tally) Fail(o verify.Outcome) {
	if n := t[o]; n > 0 {
		t[Failed] += n
		delete(t, o)
	}
}

// Failed is the key of the objects that no verdict reached and of those whose verdict the sink could not carry out. It is
// no outcome of verify, whose outcomes start at 1.
const Failed verify.Outcome = 0

// Pulled is what one [Transport.Pull] or [Transport.Deliver] did, for status.json, the applied report and a push's answer.
type Pulled struct {
	// Inbox is the drain's result without its items: the refusals by reason, and the files left and read unread.
	Inbox spool.Result
	// Grants, Records and Syncs count the objects by their verdict. A proof that is withheld counts as Refused, since it is
	// not a sync.
	Grants, Records, Syncs Tally
	// Refusals say, for each grants document and record that stands Refused, which it was and the verifier's reason, in
	// the order decided. The text is not clipped.
	Refusals []string
}

type Transport struct {
	sp    *spool.Spool
	build string
	check Checker
}

func Open(base string, l spool.Layout, build string, c Checker) (*Transport, error) {
	sp, err := spool.Open(base, l)
	if err != nil {
		return nil, err
	}
	return &Transport{sp: sp, build: build, check: c}, nil
}

func (t *Transport) Close() { t.sp.Close() }

func (t *Transport) Approvals() (spool.Approvals, error) { return t.sp.Approvals() }

func (t *Transport) WriteApprovals(a spool.Approvals) error { return t.sp.WriteApprovals(a) }

func (t *Transport) FetcherKey() ([]byte, error) { return t.sp.FetcherKey() }

func newPulled(res spool.Result) Pulled {
	res.Items = nil
	return Pulled{Inbox: res, Grants: Tally{}, Records: Tally{}, Syncs: Tally{}}
}

func addCounts(into *spool.Result, from spool.Result) {
	if into.Refused == nil {
		into.Refused = map[spool.Reason]int{}
	}
	for why, n := range from.Refused {
		into.Refused[why] += n
	}
	into.Unread += from.Unread
	into.Left += from.Left
	into.More = into.More || from.More
}

// Pull writes sync's config, drains the inbox, delivers what it held ([Transport.Deliver]), then runs the second pass
// over the policy files and the marker and the third over the request files, so that no policy or request file stays in
// the inbox and holds sync's later batches off. The caller holds apply's state lock for the whole run, since Pull writes
// etc/sync.json outside the reports lock and [Transport.Tidy]'s sweep would otherwise remove its temporary file.
func (t *Transport) Pull(ctx context.Context, now time.Time, cfg spool.SyncConfig, sink Sink) (Pulled, error) {
	var errs []error
	if err := t.sp.WriteSyncConfig(cfg); err != nil {
		errs = append(errs, err)
	}
	p, err := t.firstPass(ctx, now, sink)
	counted, perr := t.policyPass(ctx, sink)
	addCounts(&p.Inbox, counted)
	counted, rerr := t.requestPass(sink)
	addCounts(&p.Inbox, counted)
	return p, errors.Join(append(errs, err, perr, rerr)...)
}

// requestPass is the third drain, whose items go to the sink. A drain that fails hands the sink nothing.
func (t *Transport) requestPass(sink Sink) (spool.Result, error) {
	res, err := t.sp.DrainRequests(t.build)
	items := res.Items
	res.Items = nil
	if err != nil {
		return res, err
	}
	sink.Requests(items)
	return res, nil
}

// firstPass is the first drain and its delivery, and returns only what is counted, so that nothing the pass read is live
// once it returns.
func (t *Transport) firstPass(ctx context.Context, now time.Time, sink Sink) (Pulled, error) {
	res, err := t.sp.Drain(t.build)
	if err != nil {
		return newPulled(res), err
	}
	return t.Deliver(ctx, now, res, sink)
}

// policyPass writes outbox/policy.json last, after everything that the sink did, and only when it differs from the file. A
// sink that fails leaves it as it was, which sync reads as not yet kept and asks for again.
func (t *Transport) policyPass(ctx context.Context, sink Sink) (spool.Result, error) {
	res, err := t.sp.DrainPolicy(t.build)
	items := res.Items
	res.Items = nil
	if err != nil {
		return res, err
	}
	held, herr := t.sp.PolicyHeld()
	out, err := sink.Policy(ctx, PolicyIn{Items: items, Held: held, HeldOK: herr == nil})
	if out.Refused > 0 {
		res.Refused[spool.RefusedKind] += out.Refused
	}
	switch {
	case err != nil:
		return res, err
	case out.Keep && (herr != nil || out.Held != held):
		return res, t.sp.WritePolicyHeld(out.Held)
	case !out.Keep && !errors.Is(herr, fs.ErrNotExist):
		return res, t.sp.RemovePolicyHeld()
	}
	return res, nil
}

// Deliver gives the objects of res to the sink in 3 stages: grants documents, then revocation records, then sync proofs,
// unless the sink runs the records stage earlier ([Sink.Ahead]). Every stage runs whatever an earlier one did, so a
// failing, refused or deferred grants document never holds up a revocation record. An object counts under its verdict
// only when the sink carried that out, and otherwise as [Failed].
func (t *Transport) Deliver(ctx context.Context, now time.Time, res spool.Result, sink Sink) (Pulled, error) {
	p := newPulled(res)
	var errs []error
	var grants, records, syncs []verify.Signed
	for _, e := range res.Items {
		s := verify.Signed{Raw: e.Object, Sigs: e.Sigs}
		switch e.Kind {
		case wire.KindGrants:
			grants = append(grants, s)
		case wire.KindRevocation:
			records = append(records, s)
		case wire.KindSync:
			syncs = append(syncs, s)
		case wire.KindPolicy, wire.KindMarker, wire.KindRequest:
		}
	}
	var ran bool
	var rerr error
	run := func(ctx context.Context) {
		if !ran {
			ran, rerr = true, t.records(ctx, now, records, sink, &p)
		}
	}
	sink.Ahead(run)
	errs = append(errs, t.grants(ctx, now, grants, sink, &p))
	run(ctx)
	errs = append(errs, rerr, t.syncs(ctx, syncs, sink, &p))
	return p, errors.Join(errs...)
}

func (t *Transport) grants(ctx context.Context, now time.Time, pending []verify.Signed, sink Sink, p *Pulled) error {
	var errs []error
	for len(pending) > 0 {
		var deferred []verify.Signed
		applied := false
		for _, s := range pending {
			v, err := t.check.Grants(ctx, s.Raw, s.Sigs, now)
			if err != nil {
				p.Grants[Failed]++
				errs = append(errs, err)
				continue
			}
			if v.Outcome == verify.Deferred {
				deferred = append(deferred, s)
				continue
			}
			got, err := sink.Grants(ctx, v, s)
			if err != nil {
				p.Grants[Failed]++
				errs = append(errs, err)
				continue
			}
			p.Grants[got.Outcome]++
			p.refused("grants document", s.Raw, got)
			applied = applied || got.Outcome == verify.Accepted
		}
		if !applied {
			p.Grants[verify.Deferred] += len(deferred)
			break
		}
		pending = deferred
	}
	return errors.Join(errs...)
}

func (t *Transport) records(ctx context.Context, now time.Time, round []verify.Signed, sink Sink, p *Pulled) error {
	if len(round) == 0 {
		return nil
	}
	verdicts, err := t.check.Records(ctx, round, now, t.reportedMark())
	if err != nil {
		p.Records[Failed] += len(round)
		return err
	}
	errs := sink.Records(ctx, round, verdicts)
	for i, v := range verdicts {
		if i < len(errs) && errs[i] != nil {
			p.Records[Failed]++
			continue
		}
		p.Records[v.Outcome]++
		p.refused("revocation record", round[i].Raw, v.Verdict)
	}
	return errors.Join(errs...)
}

func (p *Pulled) refused(what string, raw []byte, v verify.Verdict) {
	if v.Outcome == verify.Refused {
		p.Refusals = append(p.Refusals, fmt.Sprintf("%s %s: %v", what, bundle.RecordID(raw), v.Reason))
	}
}

// reportedMark is the time mark of the host's last applied report, which the coordinator judges the host's records by, or
// the zero time when none decodes. With the zero time no record counts as spent, since dropping one by the wrong mark
// would put the digest out of step with the coordinator's.
func (t *Transport) reportedMark() time.Time {
	if s, err := t.sp.LastApplied(); err == nil {
		if r, err := report.Last(s); err == nil {
			return time.Unix(int64(r.TimeMark), 0) //nolint:gosec // G115: the decoder holds a mark to 2^53-1
		}
	}
	return time.Time{}
}

func (t *Transport) syncs(ctx context.Context, proofs []verify.Signed, sink Sink, p *Pulled) error {
	if len(proofs) == 0 {
		return nil
	}
	want, err := sink.Expect(ctx)
	if err == nil {
		want.Nonces, err = t.sp.Nonces()
	}
	if err != nil {
		p.Syncs[Failed] += len(proofs)
		return err
	}
	var errs []error
	for _, s := range proofs {
		proof, err := t.check.SyncProof(ctx, s.Raw, s.Sigs[0], want)
		switch {
		case err == nil:
			p.Syncs[verify.Accepted]++
		case errors.Is(err, verify.ErrNoApplied):
			// A fresh host has no applied document, so no keys to check a proof under.
			err = fmt.Errorf("%w: %w", verify.ErrNotSync, err)
			p.Syncs[verify.Refused]++
		case errors.Is(err, verify.ErrNotSync), errors.Is(err, verify.ErrWithheld):
			p.Syncs[verify.Refused]++
		default:
			p.Syncs[Failed]++
			errs = append(errs, err)
			continue
		}
		if serr := sink.Sync(ctx, proof, err); serr != nil {
			errs = append(errs, serr)
		}
	}
	return errors.Join(errs...)
}

// Report runs write with a [report.Publisher] over the outbox under the reports lock, which it waits for until ctx is
// done; the lock keeps 2 writers from taking the same ts or losing a nonce. The caller also holds apply's state lock.
func (t *Transport) Report(ctx context.Context, seal report.Seal, write func(report.Publisher) error) error {
	return t.locked(ctx, func() error { return write(report.Publisher{Out: t.sp, Seal: seal}) })
}

// QueueRecord writes the copy of the record s to the outbox as pending, under the reports lock, for sync to post once a
// sealed report covers it. The caller holds apply's state lock.
func (t *Transport) QueueRecord(ctx context.Context, s verify.Signed) error {
	return t.locked(ctx, func() error {
		return t.sp.WriteRecord(wire.Envelope{Build: t.build, Kind: wire.KindRevocation, Object: s.Raw, Sigs: s.Sigs})
	})
}

// Tidy removes the temporary files that a crashed writer left and the reports past their retention, as a run starts, under
// the reports lock. The caller also holds apply's state lock, since the sweep would remove the temporary file of a
// [Transport.Pull] writing sync's config. Its error never stops a run, and it returns how many record copies it pruned,
// since an unposted copy is lost to the coordinator.
func (t *Transport) Tidy(ctx context.Context, now time.Time) (prunedRecords int, err error) {
	err = t.locked(ctx, func() error {
		var rerr error
		prunedRecords, rerr = t.sp.PruneRecords()
		return errors.Join(t.sp.SweepTemps(), t.sp.PruneLogins(now), t.sp.PruneClaims(now), rerr)
	})
	return prunedRecords, err
}

func (t *Transport) locked(ctx context.Context, fn func() error) error {
	unlock, err := t.sp.LockReports(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}
