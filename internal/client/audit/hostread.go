package audit

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// ErrHostRead is a call for a host's documents that failed, as against one that answered. The run ends: a coordinator that
// can't be asked is not a coordinator that holds nothing.
var ErrHostRead = errors.New("audit: a host's documents could not be read")

// maxLoginPages is the most pages of ListLoginReports that a run reads for 1 host, which is 16,000 reports. Reports not
// reached are missing, which is withheld or not covered.
const maxLoginPages = 16

type loginDoc struct {
	report  hostreport.LoginReport
	payload []byte
}

// hostRead is what a run read of 1 host. Nothing in it rests on the coordinator's word: the key document passed the head's
// admin keys, and each report passed that document's key.
type hostRead struct {
	name    string
	keyed   bool
	key     hostreport.KeyDoc
	applied *hostreport.AppliedReport
	logins  []loginDoc
}

// readHosts reads, for each host that the held policy head lists, its applied report and the login reports that coverage
// needs. The held head is the record's head before step 3 follows to the coordinator's, so a host that step 3 adds is read
// from the next run.
func (r *run) readHosts(ctx context.Context) ([]hostRead, error) {
	docs, err := r.Archive.Versions(ctx, r.Policy.Floor())
	if err != nil {
		return nil, fmt.Errorf("audit: the held policy head could not be read: %w", err)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%w: it holds no version", ErrArchive)
	}
	head := docs[len(docs)-1]
	reads := make([]hostRead, 0, head.Hosts.Len())
	fresh := make(map[string]*hosts.KeptKeyDoc)
	var readErr error
	for host := range head.Hosts.All() {
		read, err := r.readHost(ctx, head, host.Name, fresh)
		if err != nil {
			readErr = err
			break
		}
		reads = append(reads, read)
	}
	// What verified is kept even when a later host could not be read, so that the floor of a document that was taken never
	// stays behind the document.
	if err := errors.Join(readErr, r.HostKeys.Keep(fresh)); err != nil {
		return nil, err
	}
	return reads, nil
}

// readHost leaves the host unkeyed when its key document is missing, does not verify under the head or is not newer than the one
// kept, and does not keep a report that does not verify, which makes it a gap and never a clean report. Only a call that failed
// is an error, and a verified document that replaces the kept one is put in fresh for [HostKeys.Keep].
func (r *run) readHost(ctx context.Context, head policydoc.Doc, name string, fresh map[string]*hosts.KeptKeyDoc) (hostRead, error) {
	kept := r.HostKeys.Kept(name)
	read := enrol.KeyDocRead{
		Service: r.Service, Tenant: r.Tenant, Host: name, Read: r.Read, Verifier: r.Verifier, Head: head, Kept: kept, Dropped: r.HostKeys.Dropped(), Now: r.Now(),
	}
	doc, record, err := enrol.ReadKeyDoc(ctx, read)
	switch {
	case errors.Is(err, enrol.ErrCallFailed):
		return hostRead{}, fmt.Errorf("%w: %w", ErrHostRead, err)
	case err != nil:
		return hostRead{name: name}, nil //nolint:nilerr // a key document that is missing, unverified or not newer than the kept one leaves the host unkeyed, which is no failure of the run
	}
	if record != kept {
		fresh[name] = record
	}
	out := hostRead{name: name, keyed: true, key: doc}
	switch report, err := enrol.ReportUnder(ctx, read, doc); {
	case err == nil:
		out.applied = &report
	case errors.Is(err, enrol.ErrCallFailed):
		return hostRead{}, fmt.Errorf("%w: %w", ErrHostRead, err)
	}
	if out.logins, err = r.readLogins(ctx, out); err != nil {
		return hostRead{}, err
	}
	return out, nil
}

// wanted is the login reports that coverage may need of a host: every report above the last judged seq up to the
// login_seq of its newest applied report with the cap, and each report that an earlier run listed as missing.
type wanted struct {
	above, upTo uint64
	listed      map[uint64]bool
	since       uint64
}

func (w wanted) has(seq uint64) bool { return seq > w.above && seq <= w.upTo || w.listed[seq] }

func (w wanted) none() bool { return w.upTo <= w.above && len(w.listed) == 0 }

// wanted starts the read at the `ts` of the last judged report, or of the oldest listed report when that is older, and at the
// start for a host that has judged nothing. A host whose clock stepped back has its reports below that read as missing, which
// is withheld or not covered and never clean.
func (h Host) wanted() wanted {
	w := wanted{above: h.LastJudgedSeq, listed: make(map[uint64]bool, len(h.Listed))}
	if h.ProofApplied != nil && !h.ReusedNumbers {
		w.upTo = h.ProofApplied.LoginSeq
	}
	oldest := h.LastJudgedTS
	for _, l := range h.Listed {
		w.listed[l.Seq] = true
		oldest = min(oldest, l.TS)
	}
	if h.LastJudgedSeq != 0 {
		w.since = oldest / 1_000_000
	}
	return w
}

// readLogins keeps only the login reports of 1 host that verify under the host's key document by [enrol.CheckLoginReport]; one
// that does not verify or names another host is missing. The order of a page decides nothing, and `received_at` is never read.
func (r *run) readLogins(ctx context.Context, rd hostRead) ([]loginDoc, error) {
	view := r.state.entryOf(rd.name, rd.key.Key)
	if rd.applied != nil {
		view.take(*rd.applied, r.now)
	}
	want := view.wanted()
	if want.none() {
		return nil, nil
	}
	key, err := rd.key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("audit: the report key of %s is no key: %w", rd.name, err)
	}
	req := &ownerv1.ListLoginReportsRequest{Host: rd.name, Kind: ownerv1.ReportKind_REPORT_KIND_LOGINS, Limit: ownerv1.MaxLimit}
	if want.since != 0 {
		req.Since = &want.since
	}
	var out []loginDoc
	for range maxLoginPages {
		page, ok, err := coordinator.ListLoginReports(ctx, r.Service, r.Tenant, r.Read, req)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHostRead, err)
		}
		if !ok {
			break
		}
		for _, stored := range page.GetReports() {
			signed := stored.GetReport()
			report, err := enrol.CheckLoginReport(ctx, r.Verifier, key, rd.name, signed.GetPayload(), signed.GetSig())
			if err == nil && want.has(report.Seq) {
				out = append(out, loginDoc{report: report, payload: slices.Clone(signed.GetPayload())})
			}
		}
		next := page.GetNext()
		if next == "" {
			break
		}
		req.After = &next
	}
	return out, nil
}
