package audit

import (
	"cmp"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type covInput struct {
	entries  []Host
	start    uint64
	noKeyDoc bool
	applied  *appliedSpec
	logins   []loginSpec
	endless  bool
	emptyLog bool
	kept     *hosts.KeptKeyDoc
	keys     *fakeHostKeys
	prep     func(*State)
	archive  func(testing.TB) *fakeArchive
	err      error
}

type covWant struct {
	standing  Standing
	why       Why
	since     uint64
	ahead     bool
	noEntry   bool
	judged    uint64
	judgedTS  uint64
	through   uint64
	dropMark  uint64
	pending   []uint64
	listed    []uint64
	links     []uint64
	entries   []wantEntry
	lists     int
	listSince uint64
}

type wantEntry struct {
	kind           Kind
	seqFrom, seqTo uint64
	at, to         uint64
}

func runCoverage(t *testing.T, in covInput) (State, Result, covWant) {
	t.Helper()
	w := &world{t: t, key: audittest.NewKey(t, 1)}
	w.log = newLog(t, 1, recent(3)...)
	state := New()
	if !in.emptyLog {
		state = w.heldFrom(w.log.Head(3))
		state.Start = cmp.Or(in.start, ago(30*day))
	}
	for _, h := range in.entries {
		h.Name, h.Key = cmp.Or(h.Name, covHost), cmp.Or(h.Key, reportKeyLine(t))
		state.Hosts = append(state.Hosts, h)
	}
	if in.prep != nil {
		in.prep(&state)
	}
	owner := t.TempDir()
	mustSave(t, owner, state)
	store, loaded, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	fake, service := audittest.Start(t, []string{w.key.Line()}, func(_ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
		if in.emptyLog {
			return nil, audittest.NotFound()
		}
		return w.honest(req), nil
	})
	var mu sync.Mutex
	var asked []*ownerv1.ListLoginReportsRequest
	served := audittest.Hosts{Logins: func(req *ownerv1.ListLoginReportsRequest) (*ownerv1.ListLoginReportsResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, req)
		if in.endless {
			next := "more"
			return &ownerv1.ListLoginReportsResponse{Next: &next}, nil
		}
		page := &ownerv1.ListLoginReportsResponse{}
		for _, l := range in.logins {
			if ts := seconds(testAt - uint64(l.age.Microseconds())); req.Since == nil || ts >= req.GetSince() { //nolint:gosec // G115: a test age is a few days
				page.Reports = append(page.Reports, l.stored(t, covHost))
			}
		}
		return page, nil
	}}
	if !in.noKeyDoc {
		served.Key = func(host string) (*commonv1.Signed, error) { return keyDocOf(t, host), nil }
	}
	if in.applied != nil {
		served.Report = func(host string) (*commonv1.Signed, error) { return in.applied.sign(t, host), nil }
	}
	fake.ServeHosts(served)
	archive := in.archive
	if archive == nil {
		archive = defaultArchive
	}
	keys := cmp.Or(in.keys, &fakeHostKeys{})
	if in.kept != nil {
		keys.kept = map[string]*hosts.KeptKeyDoc{covHost: in.kept}
	}
	env := Env{
		Service: service, Tenant: audittest.Tenant, Read: audittest.Read, Verifier: agenttest.NewVerifier(t),
		Policy: fakePolicy{floor: 7, newest: 9}, Archive: archive(t), HostKeys: keys, Now: func() time.Time { return time.UnixMicro(int64(testAt)) }, Store: store,
	}
	got, res, err := Run(t.Context(), env, loaded)
	if in.err != nil {
		if !errors.Is(err, in.err) {
			t.Fatalf("the run ended with %v, want %v", err, in.err)
		}
		return State{}, Result{}, covWant{}
	}
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return got, res, observe(got, res, asked)
}

func observe(s State, res Result, asked []*ownerv1.ListLoginReportsRequest) covWant {
	var out covWant
	out.lists = len(asked)
	if len(asked) > 0 {
		out.listSince = asked[0].GetSince()
	}
	for _, g := range s.Open.Groups {
		for _, e := range g.Entries {
			out.entries = append(out.entries, wantEntry{g.Kind, e.SeqFrom, e.SeqTo, e.At, e.To})
		}
	}
	r := res.Hosts[0]
	out.standing, out.why, out.since, out.ahead = r.Verdict.Standing, r.Verdict.Why, r.Verdict.Since, r.ClockAhead
	if len(s.Hosts) == 0 {
		out.noEntry = true
		return out
	}
	h := s.Hosts[0]
	out.judged, out.judgedTS, out.through, out.dropMark = h.LastJudgedSeq, h.LastJudgedTS, h.JudgedThrough, h.DropMark
	for _, p := range h.Pending {
		out.pending = append(out.pending, p.Seq)
	}
	for _, l := range h.Listed {
		out.listed = append(out.listed, l.Seq)
	}
	for _, j := range h.Judged {
		out.links = append(out.links, j.Seq)
	}
	return out
}

func checkCoverage(t *testing.T, in covInput, want covWant) {
	t.Helper()
	got, _, observed := runCoverage(t, in)
	if !reflect.DeepEqual(observed, want) {
		t.Errorf("the run left\n %+v\nwant\n %+v\nhost entries after: %d", observed, want, len(got.Hosts))
	}
}

func quiet(age time.Duration) Host {
	a := &Applied{TS: ago(age), Proof: true}
	return Host{Applied: a, ProofApplied: a, ProofSeen: true, JudgedThrough: a.TS}
}

func TestCoverageGivesEachHostItsVerdict(t *testing.T) {
	proof := func(age time.Duration) *appliedSpec { return &appliedSpec{age: age, proof: true} }
	tests := []struct {
		name string
		in   covInput
		want covWant
	}{
		{
			name: "a report under 24 hours old with the cap is covered",
			in:   covInput{applied: proof(hour)},
			want: covWant{standing: Covered, through: ago(hour)},
		},
		{
			name: "a report 1 second under 24 hours old is covered",
			in:   covInput{applied: proof(day - time.Second)},
			want: covWant{standing: Covered, through: ago(day - time.Second)},
		},
		{
			name: "a report 24 hours old is not covered, from 1 hour before its own ts",
			in:   covInput{applied: proof(day)},
			want: covWant{standing: NotCovered, why: WhyStale, since: ago(day + hour), through: ago(day)},
		},
		{
			name: "a report under 24 hours old that lacks the cap, when no report had it, is not checkable",
			in:   covInput{applied: &appliedSpec{age: hour}},
			want: covWant{standing: NotCheckable},
		},
		{
			name: "a stale report that lacks the cap, when no report had it, is not covered from its own ts",
			in:   covInput{applied: &appliedSpec{age: 25 * hour}},
			want: covWant{standing: NotCovered, why: WhyStale, since: ago(25 * hour)},
		},
		{
			name: "a report under 24 hours old without the cap after one with it is not covered, from 1 hour before that one",
			in:   covInput{entries: []Host{quiet(2 * hour)}, applied: &appliedSpec{age: hour}},
			want: covWant{standing: NotCovered, why: WhyLostProof, since: ago(3 * hour), through: ago(2 * hour)},
		},
		{
			name: "a host that has not reported is not covered, whatever the key document",
			in:   covInput{},
			want: covWant{standing: NotCovered, why: WhyNoReport},
		},
		{
			name: "a report that no key document's key signed is no report",
			in:   covInput{applied: &appliedSpec{age: hour, proof: true, seed: strangerSeed}},
			want: covWant{standing: NotCovered, why: WhyNoReport},
		},
		{
			name: "a host with no key document has no entry and no report",
			in:   covInput{noKeyDoc: true, applied: proof(hour)},
			want: covWant{noEntry: true, standing: NotCovered, why: WhyNoReport},
		},
		{
			name: "a key document that the service replays from before the one kept is refused, and the host is unkeyed",
			in:   covInput{kept: keptKeyDocAged(t, covHost, time.Minute), applied: proof(hour)},
			want: covWant{noEntry: true, standing: NotCovered, why: WhyNoReport},
		},
		{
			name: "a report 11 minutes ahead of the clock is host clock ahead, and changes nothing",
			in:   covInput{entries: []Host{quiet(hour)}, applied: proof(-11 * minute)},
			want: covWant{standing: Covered, ahead: true, through: ago(hour)},
		},
		{
			name: "a report 10 minutes ahead of the clock counts",
			in:   covInput{entries: []Host{quiet(hour)}, applied: proof(-10 * minute)},
			want: covWant{standing: Covered, through: ago(-10 * minute)},
		},
		{
			name: "a report that is not above the held one's ts changes nothing",
			in:   covInput{entries: []Host{quiet(hour)}, applied: proof(2 * hour)},
			want: covWant{standing: Covered, through: ago(hour)},
		},
		{
			name: "the report that makes a stale host covered again ends its not-covered period",
			in:   covInput{entries: []Host{quiet(3 * day)}, applied: proof(hour)},
			want: covWant{
				standing: Covered, through: ago(hour),
				entries: []wantEntry{{kind: KindNotCoveredPeriod, at: ago(3*day + hour), to: ago(hour)}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { checkCoverage(t, tt.in, tt.want) })
	}
}

func chainEntry(missingAge time.Duration) Host {
	a := &Applied{TS: ago(2 * hour), LoginSeq: 3, Proof: true}
	return Host{
		Applied: a, ProofApplied: a, ProofSeen: true, JudgedThrough: ago(6 * hour), LastJudgedSeq: 1, LastJudgedTS: ago(5 * hour),
		Judged:  []Judged{{Seq: 3, TS: ago(3 * hour), PrevNonempty: 2, PrevNonemptyTS: ago(missingAge)}},
		Pending: []Pending{{Seq: 2, NamedTS: a.TS, VerifiedAt: a.TS}},
	}
}

func TestCoverageWalksTheReportsThatTheHostNamed(t *testing.T) {
	proof := func(age time.Duration, loginSeq uint64) *appliedSpec {
		return &appliedSpec{age: age, loginSeq: loginSeq, proof: true}
	}
	stuck := func() Host {
		a := &Applied{TS: ago(2 * hour), LoginSeq: 7, Proof: true}
		return Host{
			Applied: a, ProofApplied: a, ProofSeen: true, JudgedThrough: ago(8 * hour), LastJudgedSeq: 4, LastJudgedTS: ago(6 * hour),
			Judged: []Judged{
				{Seq: 6, TS: ago(3 * hour), PrevNonempty: 5, PrevNonemptyTS: ago(4 * hour)},
				{Seq: 7, TS: ago(2 * hour), PrevNonempty: 6, PrevNonemptyTS: ago(3 * hour)},
			},
			Pending: []Pending{{Seq: 5, NamedTS: ago(2 * hour), VerifiedAt: ago(2 * hour)}},
		}
	}
	released := func(through time.Duration) covWant {
		return covWant{
			standing: Covered, judged: 3, judgedTS: ago(3 * hour), through: ago(through), lists: 1, listSince: seconds(ago(5 * hour)),
			entries: []wantEntry{{kind: KindWithheld, seqFrom: 2, seqTo: 2, at: ago(5 * hour), to: ago(3 * hour)}},
			listed:  []uint64{2},
		}
	}
	tests := []struct {
		name string
		in   covInput
		want covWant
	}{
		{
			name: "a chain with no gap is judged whole, and the last judged seq is the login_seq",
			in: covInput{applied: proof(hour, 3), logins: []loginSpec{
				{seq: 1, age: 5 * hour}, {seq: 3, age: 3 * hour, prev: 1, prevAge: 5 * hour},
			}},
			want: covWant{standing: Covered, judged: 3, judgedTS: ago(3 * hour), through: ago(hour), lists: 1},
		},
		{
			name: "a missing report in the middle of the chain is pending, and the last judged seq stops below it",
			in: covInput{applied: proof(hour, 3), logins: []loginSpec{
				{seq: 1, age: 5 * hour}, {seq: 3, age: 3 * hour, prev: 2, prevAge: 4 * hour},
			}},
			want: covWant{standing: Covered, judged: 1, judgedTS: ago(5 * hour), pending: []uint64{2}, links: []uint64{3}, lists: 1},
		},
		{
			name: "a pending report at 5 with 6 and 7 held keeps the last judged seq at 4",
			in: covInput{entries: []Host{stuck()}, applied: proof(90*minute, 7), logins: []loginSpec{
				{seq: 7, age: 2 * hour, prev: 6, prevAge: 3 * hour}, {seq: 6, age: 3 * hour, prev: 5, prevAge: 4 * hour},
			}},
			want: covWant{
				standing: Covered, judged: 4, judgedTS: ago(6 * hour), through: ago(8 * hour), pending: []uint64{5}, links: []uint64{6, 7},
				lists: 1, listSince: seconds(ago(6 * hour)),
			},
		},
		{
			name: "a later run follows the links of the reports that it judged, and asks for none of them again",
			in:   covInput{entries: []Host{stuck()}, applied: proof(80*minute, 7)},
			want: covWant{
				standing: Covered, judged: 4, judgedTS: ago(6 * hour), through: ago(8 * hour), pending: []uint64{5}, links: []uint64{6, 7},
				lists: 1, listSince: seconds(ago(6 * hour)),
			},
		},
		{
			name: "a report 1 hour and 1 second after the first that named a missing one lists it, as withheld",
			in:   covInput{entries: []Host{chainEntry(4 * hour)}, applied: proof(hour+time.Second, 3)},
			want: covWant{
				standing: Covered, judged: 1, judgedTS: ago(5 * hour), through: ago(6 * hour), pending: []uint64{2}, links: []uint64{3},
				lists: 1, listSince: seconds(ago(5 * hour)),
			},
		},
		{
			name: "a report 1 hour after the first that named a missing one lists it, as withheld",
			in:   covInput{entries: []Host{chainEntry(4 * hour)}, applied: proof(hour, 3)},
			want: released(hour),
		},
		{
			name: "a missing report that is 29 days old is withheld",
			in:   covInput{entries: []Host{chainEntry(29 * day)}, applied: proof(hour, 3)},
			want: released(hour),
		},
		{
			name: "a missing report that is 31 days old is not covered, and no later run lists it again",
			in:   covInput{entries: []Host{chainEntry(31 * day)}, applied: proof(hour, 3)},
			want: func() covWant {
				w := released(hour)
				w.entries[0].kind, w.listed = KindNotCoveredRun, nil
				return w
			}(),
		},
		{
			name: "a missing report that waited 24 hours by the device's clock is listed, with no later report",
			in: covInput{entries: []Host{func() Host {
				h := chainEntry(4 * hour)
				h.Pending[0].VerifiedAt = ago(day)
				return h
			}()}, applied: proof(90*minute, 3)},
			want: released(90 * minute),
		},
		{
			name: "a host whose key document went missing after a report was pending lists it as withheld once 24 hours have passed",
			in: covInput{noKeyDoc: true, entries: []Host{func() Host {
				h := chainEntry(4 * hour)
				h.Pending[0].VerifiedAt = ago(day)
				return h
			}()}},
			want: func() covWant {
				w := released(2 * hour)
				w.lists, w.listSince = 0, 0
				return w
			}(),
		},
		{
			name: "the top report missing takes the ts of the first applied report that named it",
			in: covInput{entries: []Host{func() Host {
				h := chainEntry(4 * hour)
				h.Judged, h.Pending = nil, []Pending{{Seq: 3, NamedTS: ago(2 * hour), VerifiedAt: ago(2 * hour)}}
				return h
			}()}, applied: proof(hour, 3)},
			want: covWant{
				standing: Covered, judged: 3, judgedTS: ago(2 * hour), through: ago(hour), lists: 1, listSince: seconds(ago(5 * hour)),
				entries: []wantEntry{{kind: KindWithheld, seqFrom: 3, seqTo: 3, at: ago(5 * hour), to: ago(2 * hour)}},
				listed:  []uint64{3},
			},
		},
		{
			name: "a report that another host's key signed is missing",
			in:   covInput{applied: proof(hour, 1), logins: []loginSpec{{seq: 1, age: 3 * hour, seed: strangerSeed}}},
			want: covWant{standing: Covered, pending: []uint64{1}, lists: 1},
		},
		{
			name: "a report of another host that this host's key signed is missing",
			in:   covInput{applied: proof(hour, 1), logins: []loginSpec{{seq: 1, age: 3 * hour, host: "s2"}}},
			want: covWant{standing: Covered, pending: []uint64{1}, lists: 1},
		},
		{
			name: "a coordinator whose pages never end is read to the page cap, and what it did not serve is missing",
			in:   covInput{applied: proof(hour, 1), endless: true},
			want: covWant{standing: Covered, pending: []uint64{1}, lists: 16},
		},
		{
			name: "received_at is the coordinator's order and no age: a report received 40 days ago with a ts of 2 hours ago is judged",
			in:   covInput{applied: proof(hour, 1), logins: []loginSpec{{seq: 1, age: 2 * hour, received: 40 * day}}},
			want: covWant{standing: Covered, judged: 1, judgedTS: ago(2 * hour), through: ago(hour), lists: 1},
		},
		{
			name: "2 different reports with 1 seq are reused numbers, and the host is not covered from the held report",
			in: covInput{applied: proof(hour, 2), logins: []loginSpec{
				{seq: 2, age: 3 * hour}, {seq: 2, age: 4 * hour},
			}},
			want: covWant{
				standing: NotCovered, why: WhyReusedNumbers, since: ago(hour), lists: 1,
				entries: []wantEntry{{kind: KindReusedNumbers, at: ago(hour)}},
			},
		},
		{
			name: "a login_seq below the last judged seq is reused numbers, though the newest held report lacks the cap",
			in: covInput{entries: []Host{func() Host {
				h := quiet(3 * hour)
				h.ProofApplied = &Applied{TS: ago(3 * hour), LoginSeq: 4, Proof: true}
				h.Applied, h.LastJudgedSeq, h.LastJudgedTS = &Applied{TS: ago(2 * hour)}, 4, ago(6*hour)
				return h
			}()}, applied: proof(hour, 3)},
			want: covWant{
				standing: NotCovered, why: WhyReusedNumbers, since: ago(2 * hour), judged: 4, judgedTS: ago(6 * hour), through: ago(3 * hour),
				entries: []wantEntry{{kind: KindReusedNumbers, at: ago(2 * hour)}},
			},
		},
		{
			name: "a new report key starts a new entry, and the old entry's reports above its last judged seq are 1 not-covered run",
			in: covInput{entries: []Host{{
				Key: strangerKeyLine(t), LastJudgedSeq: 2, LastJudgedTS: ago(6 * hour), DropMark: 99,
				Applied: &Applied{TS: ago(2 * day), LoginSeq: 5, Proof: true}, ProofApplied: &Applied{TS: ago(2 * day), LoginSeq: 5, Proof: true}, ProofSeen: true,
			}}, applied: proof(hour, 0)},
			want: covWant{
				standing: Covered, through: ago(hour), dropMark: 99,
				entries: []wantEntry{{kind: KindNotCoveredRun, seqFrom: 3, seqTo: 5, at: ago(6 * hour), to: ago(hour)}},
			},
		},
		{
			name: "a covered report with a lost line is a not-covered run from 1 hour before the host was judged through",
			in: covInput{entries: []Host{func() Host {
				h := quiet(5 * hour)
				h.LastJudgedSeq, h.LastJudgedTS = 1, ago(5*hour)
				h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 1, 1
				return h
			}()}, applied: proof(hour, 2), logins: []loginSpec{{seq: 2, age: 3 * hour, prev: 1, prevAge: 5 * hour, lost: 2}}},
			want: covWant{
				standing: Covered, judged: 2, judgedTS: ago(3 * hour), through: ago(hour), lists: 1, listSince: seconds(ago(5 * hour)),
				entries: []wantEntry{{kind: KindNotCoveredRun, seqFrom: 2, seqTo: 2, at: ago(6 * hour), to: ago(3 * hour)}},
			},
		},
		{
			name: "a lossy report that lost the line of a certificate login is an alarm",
			in: covInput{entries: []Host{func() Host {
				h := quiet(5 * hour)
				h.LastJudgedSeq, h.LastJudgedTS = 1, ago(5*hour)
				h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 1, 1
				return h
			}()}, applied: proof(hour, 2), logins: []loginSpec{{seq: 2, age: 3 * hour, prev: 1, prevAge: 5 * hour, lost: 2, lostCert: 1}}},
			want: covWant{
				standing: Covered, judged: 2, judgedTS: ago(3 * hour), through: ago(hour), lists: 1, listSince: seconds(ago(5 * hour)),
				entries: []wantEntry{{kind: KindLostLogin, seqFrom: 2, seqTo: 2, at: ago(6 * hour), to: ago(3 * hour)}},
			},
		},
		{
			name: "a lossy report of a host that has judged nothing runs from its own ts when that is below the device's start",
			in:   covInput{start: ago(hour), applied: proof(hour, 1), logins: []loginSpec{{seq: 1, age: 3 * hour, lost: 1}}},
			want: covWant{
				standing: Covered, judged: 1, judgedTS: ago(3 * hour), through: ago(hour), lists: 1,
				entries: []wantEntry{{kind: KindNotCoveredRun, seqFrom: 1, seqTo: 1, at: ago(3 * hour), to: ago(3 * hour)}},
			},
		},
		{
			name: "a report that an earlier run listed as missing, when the coordinator serves it, is judged and listed no more",
			in: covInput{entries: []Host{func() Host {
				h := quiet(2 * hour)
				h.LastJudgedSeq, h.LastJudgedTS = 3, ago(3*hour)
				h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 3, 3
				h.Listed = []Listed{{Seq: 2, TS: ago(4 * hour)}}
				return h
			}()}, applied: proof(hour, 3), logins: []loginSpec{{seq: 2, age: 4 * hour}}},
			want: covWant{standing: Covered, judged: 3, judgedTS: ago(3 * hour), through: ago(hour), lists: 1, listSince: seconds(ago(4 * hour))},
		},
		{
			name: "a host with nothing above its last judged seq is not asked for login reports",
			in: covInput{entries: []Host{func() Host {
				h := quiet(2 * hour)
				h.LastJudgedSeq, h.LastJudgedTS = 3, ago(3*hour)
				h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 3, 3
				return h
			}()}, applied: proof(hour, 3)},
			want: covWant{standing: Covered, judged: 3, judgedTS: ago(3 * hour), through: ago(hour)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { checkCoverage(t, tt.in, tt.want) })
	}
}

func strangerKeyLine(t testing.TB) string {
	t.Helper()
	line, _ := archivetest.ReportKey(t, strangerSeed)
	return line
}
