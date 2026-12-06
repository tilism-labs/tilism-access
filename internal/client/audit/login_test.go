package audit

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	vendorSeed   byte = 40
	customerSeed byte = 41
	otherSeed    byte = 42
	delegateSeed byte = 43
)

type loginKeys struct {
	vendor, customer, other, admin, delegate, agent string
	at                                              uint64
}

func newLoginKeys(t testing.TB) loginKeys {
	t.Helper()
	fp := func(seed byte) string {
		_, f := archivetest.Key(t, seed)
		return f
	}
	return loginKeys{
		vendor: fp(vendorSeed), customer: fp(customerSeed), other: fp(otherSeed), admin: fp(archivetest.AdminSeed), delegate: fp(delegateSeed),
		agent: fp(agentSeed), at: seconds(ago(2 * hour)),
	}
}

func (k loginKeys) login() hostreport.Login {
	return hostreport.Login{At: k.at, CA: k.vendor, CertFP: k.agent, KeyID: "agent-m", Serial: 7, User: "deploy"}
}

func (k loginKeys) row() KeptRow {
	return KeptRow{
		CA: k.vendor, CertFP: k.agent, KeyID: "agent-m", Passed: true, ScopeFrom: 7, ScopeTo: 9, Serial: 7, ValidAfter: k.at - 60, ValidBefore: k.at + 3600,
	}
}

func coveredArchive(only int) func(testing.TB) *fakeArchive {
	return func(t testing.TB) *fakeArchive {
		specs := make([]archivetest.Version, 9)
		for i := range specs {
			specs[i] = archivetest.Version{Agents: map[string]byte{"agent-m": agentSeed}, Delegate: delegateSeed}
			if only == 0 || i+1 == only {
				specs[i].Covers = map[string]string{"agent-m": "deploy"}
			}
		}
		return newArchive(t, specs...)
	}
}

func movedCAArchive(t testing.TB) *fakeArchive {
	t.Helper()
	specs := make([]archivetest.Version, 9)
	for i := range specs {
		specs[i] = archivetest.Version{Agents: map[string]byte{"agent-m": agentSeed}, CA: vendorSeed}
		if i >= 5 {
			specs[i].CA, specs[i].Customer = customerSeed, true
		}
	}
	return newArchive(t, specs...)
}

type found struct {
	kind   Kind
	reason string
}

type loginCase struct {
	name    string
	login   func(*hostreport.Login)
	row     func(*KeptRow)
	noRow   bool
	only    int
	in      func(*testing.T, loginKeys, *covInput)
	err     error
	want    []found
	outside int
	late    int
}

func runLogin(t *testing.T, c loginCase) (got []found, res Result, late int) {
	t.Helper()
	k := newLoginKeys(t)
	login := k.login()
	if c.login != nil {
		c.login(&login)
	}
	row := k.row()
	if c.row != nil {
		c.row(&row)
	}
	in := covInput{
		applied: &appliedSpec{age: hour, loginSeq: 1, proof: true},
		logins:  []loginSpec{{seq: 1, age: 2 * hour, logins: []hostreport.Login{login}}},
		archive: coveredArchive(c.only),
		prep: func(s *State) {
			s.RoutineCAs = []RoutineCA{{Fingerprint: k.vendor}, {Fingerprint: k.customer, Operator: "customer"}}
			if !c.noRow {
				s.Kept = []KeptRow{row}
			}
		},
		err: c.err,
	}
	if c.in != nil {
		c.in(t, k, &in)
	}
	state, res, _ := runCoverage(t, in)
	for _, g := range state.Open.Groups {
		for _, e := range g.Entries {
			late += len(e.Late)
			if g.Kind == KindLoginAlarm || g.Kind == KindLoginUnverified {
				got = append(got, found{g.Kind, e.Reason})
			}
		}
	}
	return got, res, late
}

func TestTheLoginCheckJudgesEachCoveredLogin(t *testing.T) {
	alarm, notTied := found{kind: KindLoginAlarm}, found{KindLoginUnverified, reasonNotTied}
	tests := []loginCase{
		{name: "a login that a row of its own matches is clean"},
		{name: "a login under a routine CA that the owner runs is skipped", noRow: true, login: func(l *hostreport.Login) { l.CA = newLoginKeys(t).customer }},
		{name: "a login under a CA that no version named is outside Tilism Access, with no alarm", noRow: true, outside: 1, login: func(l *hostreport.Login) { l.CA = newLoginKeys(t).other }},
		{name: "a login under an admin key is skipped", noRow: true, login: func(l *hostreport.Login) { l.CA = newLoginKeys(t).admin }},
		{name: "a login under a delegation's key is skipped", noRow: true, login: func(l *hostreport.Login) { l.CA = newLoginKeys(t).delegate }},
		{name: "a login with no cert_fp that a row matches in the rest is not tied to a key", login: func(l *hostreport.Login) { l.CertFP = "" }, want: []found{notTied}},
		{name: "a login with no cert_fp and no row is an alarm", noRow: true, login: func(l *hostreport.Login) { l.CertFP = "" }, want: []found{alarm}},
		{name: "a login 5 s past valid_before is clean", login: func(l *hostreport.Login) { l.At += 3600 + 5 }},
		{name: "a login 6 s past valid_before is an alarm", login: func(l *hostreport.Login) { l.At += 3600 + 6 }, want: []found{alarm}},
		{name: "a login 1 s before valid_after is an alarm", login: func(l *hostreport.Login) { l.At -= 61 }, want: []found{alarm}},
		{name: "a row that failed the issuance check clears nothing", row: func(r *KeptRow) { r.Passed = false }, want: []found{alarm}},
		{name: "a row of another agent with the same CA and serial clears nothing", row: func(r *KeptRow) { r.KeyID = "agent-x" }, want: []found{alarm}},
		{name: "a row for another key of the same agent clears nothing", row: func(r *KeptRow) { r.CertFP = newLoginKeys(t).other }, want: []found{alarm}},
		{name: "an account that only a version outside the row's scope covers is an alarm", only: 7, row: func(r *KeptRow) { r.ScopeFrom = 8 }, want: []found{alarm}},
		{name: "an account that a version of the row's scope covers is clean", only: 7},
		{
			name: "a login at or below the host's drop mark, with no row, is unverified", noRow: true,
			in: func(_ *testing.T, k loginKeys, in *covInput) { in.entries = []Host{{DropMark: k.at}} }, want: []found{{KindLoginUnverified, reasonRowDropped}},
		},
		{
			name: "a login too old for the device's start, with no row, is unverified", noRow: true,
			in: func(_ *testing.T, _ loginKeys, in *covInput) { in.start = ago(10 * hour) }, want: []found{{KindLoginUnverified, reasonBeforeStart}},
		},
		{
			name: "a login whose row of the first check failed is unverified", row: func(r *KeptRow) { r.Passed, r.FirstCheck = false, true },
			want: []found{{KindLoginUnverified, reasonFirstCheckRow}},
		},
		{
			name: "a login that a row of the first check does not cover the account of is unverified", only: 7,
			row: func(r *KeptRow) { r.ScopeFrom, r.FirstCheck = 8, true }, want: []found{{KindLoginUnverified, reasonFirstCheckRow}},
		},
		{name: "a login that meets none of the 3 reasons and has no row is an alarm", noRow: true, want: []found{alarm}},
		{
			name: "a vendor-CA login of a device that holds no head, against a log with no row, is an alarm", noRow: true, want: []found{alarm},
			in: func(_ *testing.T, _ loginKeys, in *covInput) { in.emptyLog = true },
		},
		{
			name:  "a first check notes the vendor's routine CA key of an older version, so a login under it is judged and not outside Tilism Access",
			noRow: true, want: []found{alarm},
			in: func(_ *testing.T, _ loginKeys, in *covInput) {
				in.emptyLog, in.prep, in.archive = true, nil, movedCAArchive
			},
		},
		{name: "a login stamped past the times that the state keeps is an alarm, and the state stores", noRow: true, login: func(l *hostreport.Login) { l.At = canon.MaxSafeInt }, want: []found{alarm}},
		{
			name: "a login that 2 reports hold is judged once", noRow: true, want: []found{alarm},
			in: func(_ *testing.T, k loginKeys, in *covInput) {
				in.applied.loginSeq = 2
				in.logins = append(in.logins, loginSpec{seq: 2, age: 90 * minute, prev: 1, prevAge: 2 * hour, logins: []hostreport.Login{k.login()}})
			},
		},
		{
			name: "a login that an earlier run counted is not judged again", noRow: true,
			in: func(_ *testing.T, k loginKeys, in *covInput) { counted(k, in, 1) },
		},
		{
			name: "a login that an earlier run counted once, and a report holds twice, is judged once more", noRow: true, want: []found{alarm},
			in: func(_ *testing.T, k loginKeys, in *covInput) {
				counted(k, in, 1)
				in.logins[0].logins = []hostreport.Login{k.login(), k.login()}
			},
		},
		{
			name: "a login of a report that a withheld run listed goes into that run's entry", noRow: true, late: 1,
			in: func(t *testing.T, k loginKeys, in *covInput) { listedRun(t, in, true) },
		},
		{
			name: "a login of a report whose withheld run was dismissed is a group of its own", noRow: true, want: []found{alarm},
			in: func(t *testing.T, k loginKeys, in *covInput) { listedRun(t, in, false) },
		},
		{
			name: "a row whose scope the archive lacks a version of ends the run", err: ErrArchive,
			row: func(r *KeptRow) { r.ScopeFrom = 3 },
			in: func(_ *testing.T, _ loginKeys, in *covInput) {
				whole := in.archive
				in.archive = func(t testing.TB) *fakeArchive {
					a := whole(t)
					a.docs = a.docs[4:]
					return a
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, res, late := runLogin(t, tt)
			if tt.err != nil {
				return
			}
			if !slices.Equal(got, tt.want) || res.Outside != tt.outside || late != tt.late {
				t.Errorf("the run listed %v, %d outside and %d late; want %v, %d and %d", got, res.Outside, late, tt.want, tt.outside, tt.late)
			}
		})
	}
}

func listedRun(t *testing.T, in *covInput, open bool) {
	t.Helper()
	in.applied.loginSeq, in.logins[0].seq, in.logins[0].age = 3, 2, 4*hour
	h := quiet(2 * hour)
	h.LastJudgedSeq, h.LastJudgedTS = 3, ago(3*hour)
	h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 3, 3
	h.Listed = []Listed{{Seq: 2, TS: ago(4 * hour)}}
	in.entries = []Host{h}
	fp, err := fingerprintOf(reportKeyLine(t))
	if err != nil {
		t.Fatal(err)
	}
	prep := in.prep
	in.prep = func(s *State) {
		prep(s)
		if open {
			if err := s.Open.Add(covHost, KindWithheld, Entry{ReportKey: fp, SeqFrom: 2, SeqTo: 2, At: ago(5 * hour), To: ago(3 * hour)}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func counted(k loginKeys, in *covInput, times uint64) {
	h := quiet(3 * hour)
	h.LastJudgedSeq, h.LastJudgedTS = 1, ago(3*hour)
	h.Applied.LoginSeq, h.ProofApplied.LoginSeq = 1, 1
	h.Counts = []LoginCount{{ID: hostreport.LoginID(covHost, k.login()), Times: times}}
	in.entries = []Host{h}
	in.applied.loginSeq = 2
	in.logins = []loginSpec{{seq: 2, age: 90 * minute, prev: 1, prevAge: 3 * hour, logins: []hostreport.Login{k.login()}}}
}

func TestTheCountsOfTheJudgedReportsAreKept(t *testing.T) {
	k := newLoginKeys(t)
	in := covInput{
		applied: &appliedSpec{age: hour, loginSeq: 1, proof: true},
		logins:  []loginSpec{{seq: 1, age: 2 * hour, logins: []hostreport.Login{k.login(), k.login()}}},
	}
	state, _, _ := runCoverage(t, in)
	want := []LoginCount{{ID: hostreport.LoginID(covHost, k.login()), Times: 2}}
	if got := state.Hosts[0].Counts; !slices.Equal(got, want) {
		t.Errorf("the run kept the counts %v, want %v", got, want)
	}
	if got := listOf(map[string]int{"b": 1, "a": 2, "c": 3}, 2); !slices.Equal(got, []LoginCount{{"a", 2}, {"b", 1}}) {
		t.Errorf("listOf cut the counts to %v, want the first 2 by ID", got)
	}
}
