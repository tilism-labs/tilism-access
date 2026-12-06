package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	day    = 24 * time.Hour
	hour   = time.Hour
	minute = time.Minute
	window = 2 * 86_460 * 1_000_000
)

var errEnded = errors.New("a run that ended")

func ago(d time.Duration) uint64 { return testAt - micros(d) }

// readProcedures are the procedures that a run may call, which are all reads: nothing that the check finds is refused or revoked.
var readProcedures = []string{"GetCoordinatorKeys", "ListAuditRows", "GetPolicy", "GetHostReport", "GetHostKey", "ListLoginReports"}

type rowSpec struct {
	kind   string
	ts     uint64
	issued bool
	cert   *auditlog.CertIssued
}

func rv(ts uint64) rowSpec  { return rowSpec{kind: "revoke", ts: ts} }
func iss(ts uint64) rowSpec { return rowSpec{ts: ts, issued: true} }

func issCert(ts uint64, c auditlog.CertIssued) rowSpec {
	return rowSpec{ts: ts, issued: true, cert: &c}
}

func certNow(t testing.TB, seed byte) auditlog.CertIssued {
	_, fp := archivetest.Key(t, seed)
	now := testAt / 1_000_000
	return auditlog.CertIssued{CA: testFP, Cert: testHash, CertFP: fp, KeyID: "agent-m", Serial: 7, ValidAfter: now - 600, ValidBefore: now + 3000}
}

func newLog(t testing.TB, first uint64, specs ...rowSpec) *audittest.Log {
	t.Helper()
	l := audittest.NewLog(t, first)
	_, agentFP := archivetest.Key(t, agentSeed)
	for _, s := range specs {
		switch {
		case s.cert != nil:
			l.AddIssued(s.ts, *s.cert)
		case s.issued:
			l.AddIssued(s.ts, auditlog.CertIssued{CA: testFP, Cert: testHash, CertFP: agentFP, KeyID: "agent-m", Serial: 1, ValidAfter: 100, ValidBefore: 3700})
		default:
			l.Add(s.kind, s.ts)
		}
	}
	return l
}

func recent(n int) []rowSpec {
	out := make([]rowSpec, 0, n)
	for i := range n {
		out = append(out, rv(ago(time.Duration(n-i)*10*minute)))
	}
	return out
}

type world struct {
	t       *testing.T
	log     *audittest.Log
	key     audittest.Key
	other   audittest.Key
	cancel  context.CancelFunc
	reqs    []*ownerv1.ListAuditRowsRequest
	archive *fakeArchive
}

func (w *world) honest(req *ownerv1.ListAuditRowsRequest) *ownerv1.ListAuditRowsResponse {
	w.reqs = append(w.reqs, req)
	return w.log.Answer(w.key, req)
}

func (w *world) heldFrom(h auditlog.Head) State {
	s := New()
	signed := w.key.Sign(w.t, h)
	s.Held = &HeldHead{
		Floor: 4, Hash: h.Hash, Seq: h.Seq, Tenant: h.Tenant, TS: h.TS,
		Signed: SignedHead{Key: signed.Key, Payload: string(signed.Payload), Sig: string(signed.Sig)},
	}
	s.Checked, s.FirstCheckSeq, s.Start = true, 2, h.TS
	return s
}

func seqs(rows []auditlog.Row) []uint64 {
	var out []uint64
	for _, r := range rows {
		out = append(out, r.Seq)
	}
	return out
}

func hasGroup(s State, kind Kind) bool {
	return slices.ContainsFunc(s.Open.Groups, func(g Group) bool { return g.Kind == kind })
}

type serveFn func(w *world, n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error)

func limitAt(n int, limit uint32, then serveFn) serveFn {
	return func(w *world, i int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
		if i == n {
			req = &ownerv1.ListAuditRowsRequest{FromSeq: req.GetFromSeq(), SinceTs: req.SinceTs, Limit: limit}
		}
		return then(w, i, req)
	}
}

func honestServe(w *world, _ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
	return w.honest(req), nil
}

func TestARunChecksTheChainOfTheLog(t *testing.T) {
	type tc struct {
		name    string
		log     func(t *testing.T) *audittest.Log
		state   func(w *world) State
		serve   serveFn
		restart bool
		outcome Outcome
		refusal error
		err     error
		stored  bool
		check   func(t *testing.T, w *world, s State, res Result)
		archive func(t *testing.T) *fakeArchive
		policy  fakePolicy
	}
	firstRows := func(t *testing.T) *audittest.Log {
		return newLog(t, 1, rv(ago(5*day)), rv(ago(4*day)), iss(testAt-window-1), iss(testAt-window), iss(testAt))
	}
	aboveOne := func(age time.Duration) func(*testing.T) *audittest.Log {
		return func(t *testing.T) *audittest.Log {
			return newLog(t, 5, rv(ago(age)), rv(ago(age)+micros(minute)))
		}
	}
	gapLog := func(rowAge time.Duration) func(*testing.T) *audittest.Log {
		return func(t *testing.T) *audittest.Log { return newLog(t, 10, rv(ago(rowAge)), rv(ago(0))) }
	}
	oldHeld := func(w *world) State {
		return w.heldFrom(auditlog.Head{Hash: testHash, Seq: 3, Tenant: audittest.Tenant, TS: ago(60 * day)})
	}
	heldAt3 := func(w *world) State { return w.heldFrom(w.log.Head(3)) }
	withDrops := func(s State) State {
		s.DropBounds = []DropBound{{Fingerprint: testFP}}
		return s
	}
	jumpLog := func(n int) func(*testing.T) *audittest.Log {
		return func(t *testing.T) *audittest.Log {
			specs := []rowSpec{rv(ago(70 * day)), rv(ago(70 * day)), rv(ago(70 * day)), rv(ago(60 * day)), rv(ago(60 * day)), rv(ago(60 * day)), rv(ago(35 * day))}
			for len(specs) < n-1 {
				specs = append(specs, rv(ago(34*day)))
			}
			return newLog(t, 1, append(specs, rv(ago(0)))...)
		}
	}
	trimAt := func(n int, first uint64, then serveFn) serveFn {
		return func(w *world, i int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
			if i == n {
				w.log.Trim(first)
			}
			return then(w, i, req)
		}
	}
	badHead := func(w *world, req *ownerv1.ListAuditRowsRequest) *ownerv1.ListAuditRowsResponse {
		resp := w.honest(req)
		resp.Head = w.other.Sign(w.t, w.log.Newest())
		return resp
	}
	laterHead := func(head func(w *world) auditlog.Head) serveFn {
		return limitAt(1, 2, func(w *world, n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
			resp := w.honest(req)
			if n == 2 {
				resp.Head = w.key.Sign(w.t, head(w))
			}
			return resp, nil
		})
	}
	forkLog := func(t *testing.T) *audittest.Log {
		rows := recent(3)
		rows[len(rows)-1].kind = "enrol"
		return newLog(t, 1, rows...)
	}
	extends := func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(3)...) }

	tests := []tc{
		{
			name: "a run reads on from the held head, stores the run's head with this run's floor and binds the drops of an earlier run to it",
			log: func(t *testing.T) *audittest.Log {
				return newLog(t, 1, rv(ago(60*minute)), rv(ago(50*minute)), rv(ago(40*minute)), iss(ago(30*minute)), rv(ago(20*minute)), iss(ago(10*minute)))
			},
			state:   func(w *world) State { return withDrops(heldAt3(w)) },
			outcome: Stored, stored: true,
			check: func(t *testing.T, w *world, s State, res Result) {
				if s.Held.Seq != 6 || s.Held.Floor != 7 || !slices.Equal(seqs(res.Issued), []uint64{4, 6}) || res.Newest != 9 {
					t.Errorf("held seq %d floor %d, issued %v, newest %d; want 6, 7, [4 6], 9", s.Held.Seq, s.Held.Floor, seqs(res.Issued), res.Newest)
				}
				if s.DropBounds[0] != (DropBound{Fingerprint: testFP, Bounded: true, Seq: 6}) {
					t.Errorf("the drop's bound is %+v, want the stored head's seq 6", s.DropBounds[0])
				}
			},
		},
		{
			name: "a head equal to the held head ends the chain check, keeps the held head and binds the drops of an earlier run to it",
			log:  extends, state: func(w *world) State { return withDrops(heldAt3(w)) },
			outcome: Unchanged, stored: true,
			check: func(t *testing.T, w *world, s State, res Result) {
				if s.Held.Seq != 3 || s.Held.Floor != 4 || len(res.Issued) != 0 {
					t.Errorf("held seq %d floor %d, issued %v; want the held head's 3 and 4 and no row", s.Held.Seq, s.Held.Floor, seqs(res.Issued))
				}
				if s.DropBounds[0] != (DropBound{Fingerprint: testFP, Bounded: true, Seq: 3}) {
					t.Errorf("the drop's bound is %+v, want the held head's seq 3", s.DropBounds[0])
				}
			},
		},
		{
			name: "a head at the held seq with another row is a refusal that keeps the held head and the drops' bounds as they were",
			log:  forkLog, state: func(w *world) State { return withDrops(w.heldFrom(newLog(t, 1, recent(3)...).Head(3))) },
			outcome: Refused, refusal: ErrNotExtend, stored: true,
			check: func(t *testing.T, w *world, s State, _ Result) {
				if s.RefusedLatest == nil || s.Held.Seq != 3 || s.DropBounds[0].Bounded || !hasGroup(s, KindRefusal) {
					t.Errorf("refused %v, held %d, drop %+v, refusal listed %v; want the head kept, the held head and the drop as they were, and the refusal listed",
						s.RefusedLatest != nil, s.Held.Seq, s.DropBounds[0], hasGroup(s, KindRefusal))
				}
				if err := s.Open.Dismiss(GroupID("", KindRefusal, dayOf(testAt))); err != nil || !s.RefusalStands {
					t.Errorf("dismissing the refusal entry gave %v and the refusal stands is %v; want no error and true, because the owner's dismissal ends no refusal", err, s.RefusalStands)
				}
			},
		},
		{
			name: "a head with a lower seq than the held head is a refusal",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(2)...) }, state: func(w *world) State { return w.heldFrom(newLog(t, 1, recent(3)...).Head(3)) },
			outcome: Refused, refusal: ErrNotExtend, stored: true,
		},
		{
			name: "not_found while the device holds a head is a rewind, which keeps no head",
			log:  extends, state: heldAt3,
			serve: func(*world, int, *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return nil, audittest.NotFound()
			},
			outcome: Refused, refusal: ErrRewind, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if s.RefusedLatest != nil || s.Held == nil || !s.RefusalStands {
					t.Errorf("a rewind has no head to keep and drops none, and a refusal stands: refused %v, held %v, stands %v", s.RefusedLatest, s.Held, s.RefusalStands)
				}
			},
		},
		{
			name: "not_found for a device that holds no head is an empty log: the run completes and the next one is a first check",
			log:  extends,
			serve: func(*world, int, *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return nil, audittest.NotFound()
			},
			outcome: Empty, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if s.Held != nil || s.Checked || s.FirstCheckSeq != 0 || s.LastRun != testAt {
					t.Errorf("held %v, checked %v, first check %d, last run %d; want no head, no check and the run's time %d",
						s.Held, s.Checked, s.FirstCheckSeq, s.LastRun, testAt)
				}
			},
		},
		{
			name:    "a first check reads from 2 lifetimes before the head, chains from the row before and does not judge it",
			log:     firstRows,
			outcome: Stored, stored: true,
			check: func(t *testing.T, w *world, s State, res Result) {
				if !s.Checked || s.FirstCheckSeq != 5 || s.Start != testAt-window || s.Held.Floor != 7 || !slices.Equal(seqs(res.Issued), []uint64{4, 5}) {
					t.Errorf("checked %v, first check seq %d, start %d, floor %d, issued %v; want true, 5, %d, 7, [4 5]",
						s.Checked, s.FirstCheckSeq, s.Start, s.Held.Floor, seqs(res.Issued), testAt-window)
				}
			},
		},
		{
			name: "a first check whose row before the first returned row is not the one that the first returned row names is a refusal",
			log:  firstRows,
			serve: func(w *world, _ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				resp := w.honest(req)
				if req.GetFromSeq() == 3 && req.GetLimit() == 1 {
					other := newLog(w.t, 1, rv(ago(5*day)), rv(ago(4*day)), iss(testAt-window-2))
					resp.Rows = [][]byte{other.Raw(3)}
				}
				return resp, nil
			},
			outcome: Refused, refusal: auditlog.ErrPrevHash, stored: true,
		},
		{
			name: "a first check whose first row is at a first_seq above 1 and 29 days old is a refusal",
			log:  aboveOne(29 * day), outcome: Refused, refusal: ErrFirstRow, stored: true,
		},
		{
			name: "a first check whose first row is at a first_seq above 1 and 31 days old starts there",
			log:  aboveOne(31 * day), outcome: Stored, stored: true,
		},
		{
			name: "a gap after 30 days lists the gap and starts anew, and a first row of 29 days old is a refusal",
			log:  gapLog(35 * day), state: oldHeld, outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if s.Start != ago(35*day) || !hasGroup(s, KindGap) || s.Held.Seq != 11 || !s.Checked {
					t.Errorf("start %d, gap listed %v, held %d, checked %v; want %d, true, 11, true", s.Start, hasGroup(s, KindGap), s.Held.Seq, s.Checked, ago(35*day))
				}
			},
		},
		{
			name: "a gap whose first row is 29 days old is a refusal",
			log:  gapLog(29 * day), state: oldHeld, outcome: Refused, refusal: ErrGap, stored: true,
		},
		{
			name: "1 retention jump under a run starts the chain check again at the gap",
			log:  jumpLog(8), state: func(w *world) State { return w.heldFrom(w.log.Head(3)) },
			serve: limitAt(1, 2, func(w *world, n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return trimAt(2, 7, honestServe)(w, n, req)
			}),
			outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if s.Held.Seq != 8 || !hasGroup(s, KindGap) {
					t.Errorf("held %d, gap listed %v; want 8 and true", s.Held.Seq, hasGroup(s, KindGap))
				}
			},
		},
		{
			name: "a second retention jump in 1 run is a refusal",
			log:  jumpLog(10), state: func(w *world) State { return w.heldFrom(w.log.Head(3)) },
			serve:   limitAt(1, 2, trimAt(2, 7, limitAt(3, 1, trimAt(4, 9, honestServe)))),
			outcome: Refused, refusal: ErrRetention, stored: true,
		},
		{
			name: "a later head that names another hash for the run's head is a refusal that keeps that head",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			serve: laterHead(func(w *world) auditlog.Head {
				h := w.log.Newest()
				h.Hash = strings.Repeat("cd", 32)
				return h
			}),
			outcome: Refused, refusal: ErrLaterHead, stored: true,
			check: func(t *testing.T, w *world, s State, _ Result) {
				if s.RefusedLatest == nil || !strings.Contains(s.RefusedLatest.Payload, strings.Repeat("cd", 32)) {
					t.Errorf("the refused head is %+v, want the later head that disagreed", s.RefusedLatest)
				}
			},
		},
		{
			name: "a later head below the run's head is a refusal",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			serve:   laterHead(func(w *world) auditlog.Head { return w.log.Head(5) }),
			outcome: Refused, refusal: ErrLaterHead, stored: true,
		},
		{
			name: "a head that fails twice ends the run and stores nothing",
			log:  extends, state: heldAt3,
			serve: func(w *world, _ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return badHead(w, req), nil
			},
			err: ErrHeadFailed,
		},
		{
			name: "a head that fails once is fetched again",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(4)...) }, state: heldAt3,
			serve: func(w *world, n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				if n == 0 {
					return badHead(w, req), nil
				}
				return w.honest(req), nil
			},
			outcome: Stored, stored: true,
		},
		{
			name: "a head 11 minutes ahead of the clock ends the run with a clock alarm and its bytes kept",
			log: func(t *testing.T) *audittest.Log {
				return newLog(t, 1, rv(ago(3*hour)), rv(ago(2*hour)), rv(ago(hour)), rv(testAt+micros(11*minute)))
			},
			state: heldAt3, err: ErrClockAhead, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if !hasGroup(s, KindClock) || s.RefusedLatest == nil || s.Held.Seq != 3 {
					t.Errorf("clock alarm %v, head kept %v, held %d; want true, true, 3", hasGroup(s, KindClock), s.RefusedLatest != nil, s.Held.Seq)
				}
			},
		},
		{
			name: "a head 9 minutes ahead of the clock is checked",
			log: func(t *testing.T) *audittest.Log {
				return newLog(t, 1, rv(ago(3*hour)), rv(ago(2*hour)), rv(ago(hour)), rv(testAt+micros(9*minute)))
			},
			state: heldAt3, outcome: Stored, stored: true,
		},
		{
			name: "a run whose context ends mid-page stores nothing",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			serve: limitAt(1, 2, func(w *world, n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				if n == 2 {
					w.cancel()
				}
				return w.honest(req), nil
			}),
			err: errEnded,
		},
		{
			name: "a restart reads as a first check, keeps the floor and the first check, lists the gap and sets every bound to 0",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) },
			state: func(w *world) State {
				s := w.heldFrom(w.log.Head(3))
				s.RefusedFirst, s.RefusedLatest, s.RefusalStands = &s.Held.Signed, &s.Held.Signed, true
				s.DropBounds = []DropBound{{Fingerprint: testFP}, {Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Bounded: true, Seq: 2}}
				return s
			},
			restart: true, outcome: Stored, stored: true,
			check: func(t *testing.T, w *world, s State, _ Result) {
				first := w.log.Head(1)
				if s.Held.Seq != 6 || s.Held.Floor != 4 || s.FirstCheckSeq != 2 || s.Start != first.TS || !hasGroup(s, KindGap) || s.RefusedLatest != nil || s.RefusalStands {
					t.Errorf("held %d floor %d, first check %d, start %d, gap %v, refused %v, refusal stands %v; want 6, 4, 2, %d, true, none, false",
						s.Held.Seq, s.Held.Floor, s.FirstCheckSeq, s.Start, hasGroup(s, KindGap), s.RefusedLatest, s.RefusalStands, first.TS)
				}
				for _, d := range s.DropBounds {
					if !d.Bounded || d.Seq != 0 {
						t.Errorf("drop %+v, want a bound of 0", d)
					}
				}
				if len(w.reqs) < 2 || w.reqs[0].FromSeq != 0 || w.reqs[1].SinceTs == nil {
					t.Errorf("requests %v; want a head from the oldest row, then a read by since_ts", w.reqs)
				}
			},
		},
		{
			name: "a run keeps each row that it read with its scope and verdict, and lists a row that fails as an alarm",
			log: func(t *testing.T) *audittest.Log {
				return newLog(t, 1, rv(ago(60*minute)), rv(ago(50*minute)), rv(ago(40*minute)), issCert(ago(30*minute), certNow(t, agentSeed)), issCert(ago(10*minute), certNow(t, 9)))
			},
			state:   heldAt3,
			outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				_, fp := archivetest.Key(t, agentSeed)
				now := testAt / 1_000_000
				want := KeptRow{CA: testFP, CertFP: fp, KeyID: "agent-m", Passed: true, ScopeFrom: 4, ScopeTo: 9, Serial: 7, ValidAfter: now - 600, ValidBefore: now + 3000}
				if len(s.Kept) != 2 || s.Kept[0] != want || s.Kept[1].Passed || s.Kept[1].ScopeFrom != 4 {
					t.Errorf("kept %+v; want the passing row %+v and a failing one of scope 4 to 9", s.Kept, want)
				}
				if !hasGroup(s, KindRowAlarm) || hasGroup(s, KindRowUnverifiable) || s.Open.Groups[0].Entries[0].Reason != reasonKey {
					t.Errorf("open entries %+v; want 1 row alarm with the reason key", s.Open.Groups)
				}
			},
		},
		{
			name: "a first check lists a row that fails as unverifiable and judges it against the newest version alone",
			log: func(t *testing.T) *audittest.Log {
				return newLog(t, 1, rv(ago(3*day)), rv(ago(2*day)), issCert(ago(20*minute), certNow(t, 9)))
			},
			outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if len(s.Kept) != 1 || !s.Kept[0].FirstCheck || s.Kept[0].ScopeFrom != 9 || !hasGroup(s, KindRowUnverifiable) || hasGroup(s, KindRowAlarm) {
					t.Errorf("kept %+v, open %+v; want a first-check row of scope 9 to 9 that is listed as unverifiable", s.Kept, s.Open.Groups)
				}
			},
		},
		{
			name: "a version that drops an agent's key lists the key as seen dropped, with no bound yet",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			archive: func(t *testing.T) *fakeArchive {
				specs := make([]archivetest.Version, 9)
				for i := range specs {
					specs[i] = archivetest.Version{Agents: map[string]byte{"agent-m": agentSeed}}
					if i < 5 {
						specs[i].Agents["old"] = 2
					}
				}
				return newArchive(t, specs...)
			},
			outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				_, old := archivetest.Key(t, 2)
				if len(s.DropBounds) != 1 || s.DropBounds[0] != (DropBound{Fingerprint: old}) {
					t.Errorf("drop bounds %+v; want the key of version 5 that version 6 dropped, with no bound", s.DropBounds)
				}
			},
		},
		{
			name: "a run under another anchor than the state's starts with no state",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) },
			state: func(w *world) State {
				s := heldAt3(w)
				s.AnchorVersion, s.AnchorHash = 1, policydoc.Hash([]byte("an older anchor"))
				s.DropBounds = []DropBound{{Fingerprint: testFP}}
				return s
			},
			outcome: Stored, stored: true,
			check: func(t *testing.T, _ *world, s State, _ Result) {
				if s.FirstCheckSeq != 6 || len(s.DropBounds) != 0 || s.AnchorHash != testAnchorHash || s.Held.Floor != 7 {
					t.Errorf("first check seq %d, drop bounds %+v, anchor %q; want a first check at seq 6 with no drop bounds under the record's anchor", s.FirstCheckSeq, s.DropBounds, s.AnchorHash)
				}
			},
		},
		{
			name: "a run that stored its head prunes the archive below the oldest version that a later run needs",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			outcome: Stored, stored: true,
			check: func(t *testing.T, w *world, _ State, _ Result) {
				if w.archive.pruned != 7 {
					t.Errorf("the archive was pruned below version %d; want 7, the floor of the head that the run stored", w.archive.pruned)
				}
			},
		},
		{
			name: "an archive that stops short of the version that the run followed to ends the run and stores nothing",
			log:  func(t *testing.T) *audittest.Log { return newLog(t, 1, recent(6)...) }, state: heldAt3,
			archive: func(t *testing.T) *fakeArchive {
				a := defaultArchive(t)
				a.docs = a.docs[:8]
				return a
			},
			err: ErrArchive,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &world{t: t, key: audittest.NewKey(t, 1), other: audittest.NewKey(t, 2)}
			w.log = tt.log(t)
			start := New()
			if tt.state != nil {
				start = tt.state(w)
			}
			owner := t.TempDir()
			mustSave(t, owner, start)
			before, err := os.ReadFile(statePath(owner))
			if err != nil {
				t.Fatal(err)
			}
			store, loaded, err := Open(owner)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w.cancel = cancel
			serve := tt.serve
			if serve == nil {
				serve = honestServe
			}
			fake, service := audittest.Start(t, []string{w.key.Line()}, func(n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return serve(w, n, req)
			})
			policy := tt.policy
			if policy.floor == 0 {
				policy.floor, policy.newest = 7, 9
			}
			if w.archive = defaultArchive(t); tt.archive != nil {
				w.archive = tt.archive(t)
			}
			env := Env{
				Service: service, Tenant: audittest.Tenant, Read: audittest.Read, Verifier: agenttest.NewVerifier(t),
				Policy: policy, Archive: w.archive, HostKeys: &fakeHostKeys{}, Now: func() time.Time { return time.UnixMicro(int64(testAt)) }, Store: store,
			}
			run := Run
			if tt.restart {
				run = Restart
			}
			got, res, err := run(ctx, env, loaded)
			if errors.Is(tt.err, errEnded) && err == nil || !errors.Is(tt.err, errEnded) && !errors.Is(err, tt.err) {
				t.Fatalf("the run ended with %v, want %v", err, tt.err)
			}
			if tt.err == nil && (res.Outcome != tt.outcome || (tt.refusal != nil && !errors.Is(res.Refusal, tt.refusal))) {
				t.Errorf("outcome %d refusal %v; want %d and %v", res.Outcome, res.Refusal, tt.outcome, tt.refusal)
			}
			after, err := os.ReadFile(statePath(owner))
			if err != nil {
				t.Fatal(err)
			}
			if stored := !bytes.Equal(before, after); stored != tt.stored {
				t.Errorf("the state file changed is %v, want %v", stored, tt.stored)
			}
			if p := fake.Procedures(); slices.ContainsFunc(p, func(name string) bool { return !slices.Contains(readProcedures, name) }) {
				t.Errorf("the run called %v, and only the reads %v are allowed", p, readProcedures)
			}
			if tt.check != nil {
				tt.check(t, w, got, res)
			}
		})
	}
}

func TestARefusalKeepsTheFirstRefusedHead(t *testing.T) {
	w := &world{t: t, key: audittest.NewKey(t, 1)}
	held := newLog(t, 1, recent(3)...)
	state := w.heldFrom(held.Head(3))
	state.DropBounds = []DropBound{{Fingerprint: testFP}}
	owner := t.TempDir()
	mustSave(t, owner, state)
	store, state, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	verifier := agenttest.NewVerifier(t)
	heads := make([]string, 0, 2)
	for _, kind := range []string{"enrol", "invite"} {
		rows := recent(3)
		rows[len(rows)-1].kind = kind
		w.log = newLog(t, 1, rows...)
		_, service := audittest.Start(t, []string{w.key.Line()}, func(_ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
			return w.honest(req), nil
		})
		env := Env{Service: service, Tenant: audittest.Tenant, Read: audittest.Read, Verifier: verifier, Policy: fakePolicy{floor: 7, newest: 9}, Archive: defaultArchive(t), HostKeys: &fakeHostKeys{},
			Now: func() time.Time { return time.UnixMicro(int64(testAt)) }, Store: store}
		var res Result
		if state, res, err = Run(t.Context(), env, state); err != nil || res.Outcome != Refused {
			t.Fatalf("a fork gave %v, %v; want a refusal", res.Outcome, err)
		}
		if state.RefusedLatest == nil {
			t.Fatal("a refusal kept no head")
		}
		heads = append(heads, state.RefusedLatest.Payload)
	}
	if len(heads) != 2 || state.RefusedFirst == nil || state.RefusedLatest == nil || state.Held == nil {
		t.Fatalf("%d heads, first %v, latest %v, held %v", len(heads), state.RefusedFirst, state.RefusedLatest, state.Held)
	}
	if state.RefusedFirst.Payload != heads[0] || state.RefusedLatest.Payload != heads[1] || heads[0] == heads[1] {
		t.Errorf("the first refused head is %q and the latest %q; want the first fork's %q and the second's %q", state.RefusedFirst.Payload, state.RefusedLatest.Payload, heads[0], heads[1])
	}
	if state.Held.Seq != 3 || state.DropBounds[0].Bounded {
		t.Errorf("held %d, drop %+v; want the held head kept and the drop unbound", state.Held.Seq, state.DropBounds[0])
	}
}
