//go:build unix

package cmd

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const tailCursor = "s=tail;i=1"

func certText(user string, serial int) string {
	return fmt.Sprintf("%s sshd-session[4]: Accepted publickey for %s from 192.0.2.10 port 50222 ssh2: ED25519-CERT SHA256:%s "+
		"ID agent-m (serial %d) CA ED25519 SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M", testServer, user, strings.Repeat("A", 43), serial)
}

func certTexts(first, n int) []string {
	var out []string
	for i := range n {
		out = append(out, certText("alice", first+i))
	}
	return out
}

type fakeJournal struct {
	batches [][]string
	at      time.Time
	tick    time.Duration
	err     error
	reads   int
}

func journal(batches ...[]string) *fakeJournal {
	return &fakeJournal{batches: batches, at: testNow.Add(-time.Hour)}
}

func (j *fakeJournal) on(r *rig) *fakeJournal {
	r.loginLog = platform.LoginLog{JournalExes: []string{"/usr/sbin/sshd"}}
	r.fake.Have = map[string]bool{"journalctl": true}
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		reads := slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, "--after-cursor=") })
		switch {
		case c.Name != "journalctl":
			return nil, nil
		case !reads:
			return []byte("-- cursor: " + tailCursor + "\n"), nil
		case j.err != nil:
			return nil, j.err
		}
		batch := j.batches[min(j.reads, len(j.batches)-1)]
		j.reads++
		r.now = r.now.Add(j.tick)
		if len(batch) == 0 {
			return nil, nil
		}
		var out strings.Builder
		for _, text := range batch {
			fmt.Fprintf(&out, "%d.000000 %s\n", j.at.Unix(), text)
		}
		fmt.Fprintf(&out, "-- cursor: s=read;i=%d\n", j.reads)
		return []byte(out.String()), nil
	}
	return j
}

func (r *rig) reportFile(dir string, seq int) string {
	return r.read(r.path("outbox", dir, fmt.Sprintf("%d.json", seq)))
}

func (r *rig) loginReport(seq int) hostreport.LoginReport {
	r.t.Helper()
	s, err := wire.ParseSealed([]byte(r.reportFile(spool.LoginsDir, seq)))
	must(r.t, err)
	got, err := hostreport.DecodeLogins(s.Payload)
	must(r.t, err)
	return got
}

func (r *rig) loginFacts() (proof bool, seq uint64, kinds []string) {
	r.t.Helper()
	a, err := r.applied()
	must(r.t, err)
	for _, f := range a.Refused.All() {
		if f.Kind == "login" || f.Kind == "login-behind" {
			kinds = append(kinds, f.Kind)
		}
	}
	return canon.ListHas(a.Caps, hostreport.CapLoginProof), a.LoginSeq, kinds
}

func (r *rig) runAt(now time.Time) {
	r.t.Helper()
	r.pipe, r.now = &fakePipeline{r: r}, now
	if code := r.run("", "run"); code != 0 {
		r.t.Fatalf("run exited %d: %s", code, r.errOut.String())
	}
}

const loginStepFailed = "the login log is not reported"

func TestALoginStepThatCrashedBeforeItsStateNumbersOnFromTheOutbox(t *testing.T) {
	for _, c := range []struct {
		name    string
		dir     string
		journal bool
	}{
		{"a journal's login reports", spool.LoginsDir, true},
		{"a syslog file's claim reports", spool.ClaimsDir, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if c.journal {
				journal([]string{certText("alice", 42)}).on(r)
			}
			r.enrolled(testTenant)
			if !c.journal {
				r.write(r.loginLog.File, testNow.Add(-time.Hour).UTC().Format(time.RFC3339)+" "+certText("alice", 42)+"\n")
			}
			r.failWrite = r.path("state", "logins.json")
			r.runAt(testNow.Add(time.Minute))
			first := r.reportFile(c.dir, 1)
			if first == "" || !strings.Contains(r.errOut.String(), loginStepFailed) {
				t.Fatalf("the run whose state write failed left outbox/%s/1.json %q and told %q; want the report and the failure", c.dir, first, r.errOut.String())
			}
			r.failWrite = ""
			r.runAt(testNow.Add(2 * time.Minute))
			if r.reportFile(c.dir, 1) != first || r.reportFile(c.dir, 2) == "" {
				t.Fatalf("after the next run outbox/%s/1.json changed (%v) and 2.json is %q; want 1 as it was and 2 written",
					c.dir, r.reportFile(c.dir, 1) != first, r.reportFile(c.dir, 2))
			}
			if c.dir == spool.LoginsDir {
				if prev, two := r.loginReport(1), r.loginReport(2); two.PrevNonEmpty != 1 || two.PrevNonEmptyTS != prev.TS {
					t.Errorf("report 2 names %d at %d as the one before; want 1 at %d", two.PrevNonEmpty, two.PrevNonEmptyTS, prev.TS)
				}
			}
		})
	}
}

func TestAHostWithNoLoginStateStartsAtTheEndOfTheLogAndReportsNoHistory(t *testing.T) {
	r := newRig(t)
	journal(certTexts(1, 3)).on(r)
	r.enrolled(testTenant)
	got, err := report.DecodeLoginState([]byte(r.read(r.path("state", "logins.json"))))
	if err != nil || got.Cursor != (report.Cursor{Journal: tailCursor}) || r.reportFile(spool.LoginsDir, 1) != "" {
		t.Errorf("enrol kept the login state %+v (%v) and wrote report %q; want the cursor %q and no report", got, err, r.reportFile(spool.LoginsDir, 1), tailCursor)
	}
}

func TestAFailedLoginStepStillSealsTheReportAndReleasesTheRecordCopies(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(r *rig, j *fakeJournal)
	}{
		{"journalctl fails", func(_ *rig, j *fakeJournal) { j.err = errors.New("exit status 1") }},
		{"the login state does not decode", func(r *rig, _ *fakeJournal) {
			b := []byte(r.read(r.path("state", "logins.json")))
			b[0] ^= 1
			must(r.t, os.WriteFile(r.path("state", "logins.json"), b, 0o600))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			j := journal([]string{certText("alice", 42)}).on(r)
			r.withApplied()
			before, err := r.applied()
			must(t, err)
			c.fault(r, j)
			state := r.read(r.path("state", "logins.json"))
			r.pipe = &fakePipeline{r: r, copies: 1}
			r.receive(strings.NewReader(push(t, 1)))
			if got := r.recordNames(); !slices.Equal(got, []string{"1.json"}) {
				t.Errorf("the records directory holds %v; want the copy released", got)
			}
			if after, err := r.applied(); err != nil || after.Nonce == before.Nonce {
				t.Errorf("the report has nonce %q after the run and %q before (%v); want a new one", after.Nonce, before.Nonce, err)
			}
			if r.read(r.path("state", "logins.json")) != state || !strings.Contains(r.errOut.String(), loginStepFailed) {
				t.Errorf("the login state changed (%v) and the run told %q; want it as it was and the failure told",
					r.read(r.path("state", "logins.json")) != state, r.errOut.String())
			}
			if proof, _, kinds := r.loginFacts(); proof || !slices.Equal(kinds, []string{"login"}) {
				t.Errorf("the report has the cap login-proof %v and the login notices %v; want no cap and the failure", proof, kinds)
			}
		})
	}
}

func TestTheAppliedReportCarriesWhatTheLoginStepFound(t *testing.T) {
	for _, c := range []struct {
		name  string
		text  string
		proof bool
		seq   uint64
		kinds []string
	}{
		{"a journal read to its end gives the cap and login_seq", certText("alice", 42), true, 1, nil},
		{"a login that the format cannot carry gives the login notice beside the cap", certText("Bad.User", 42), true, 1, []string{"login"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			journal([]string{c.text}).on(r)
			r.enrolled(testTenant)
			r.runAt(testNow.Add(time.Minute))
			if proof, seq, kinds := r.loginFacts(); proof != c.proof || seq != c.seq || !slices.Equal(kinds, c.kinds) {
				t.Errorf("the report has the cap %v, login_seq %d and the login notices %v; want %v, %d and %v", proof, seq, kinds, c.proof, c.seq, c.kinds)
			}
		})
	}
}

func TestALoginStepReadsBatchesWhileTheyAreFullWithinItsBounds(t *testing.T) {
	full := certTexts(1, hostreport.MaxBatch)
	sparse := []string{certText("alice", 1)}
	for range hostreport.MaxBatch - 1 {
		sparse = append(sparse, testServer+" sshd-session[4]: pam_unix(sshd:session): session opened for user alice")
	}
	for _, c := range []struct {
		name    string
		batches [][]string
		tick    time.Duration
		reports int
		kinds   []string
	}{
		{"a full batch is followed by the next, to the end of the log", [][]string{full, {certText("alice", 501)}, nil}, 0, 2, nil},
		{"the step's bound stops a log that stays full, and the reader is behind", [][]string{full, full, full, nil}, time.Minute, 1, []string{"login-behind"}},
		{"the outbox's count stops a log that stays full, and the reader is behind",
			append(slices.Repeat([][]string{sparse}, spool.KeptReports+1), nil), 0, spool.KeptReports, []string{"login-behind"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			j := journal(c.batches...).on(r)
			j.at = testNow.Add(-2 * time.Hour)
			r.enrolled(testTenant)
			j.tick = c.tick
			r.runAt(testNow.Add(time.Minute))
			wrote := 0
			for r.reportFile(spool.LoginsDir, wrote+1) != "" {
				wrote++
			}
			if _, _, kinds := r.loginFacts(); wrote != c.reports || !slices.Equal(kinds, c.kinds) {
				t.Errorf("the run wrote %d login reports and the login notices %v; want %d and %v", wrote, kinds, c.reports, c.kinds)
			}
		})
	}
}

func TestARolledBackHostStillReportsItsLogins(t *testing.T) {
	r := newRig(t)
	journal([]string{certText("alice", 42)}).on(r)
	r.enrolled(testTenant)
	r.write(r.path("state", "rolled-back.json"), "{}")
	before := r.read(r.path("outbox", spool.AppliedName))
	r.runAt(testNow.Add(time.Minute))
	if r.reportFile(spool.LoginsDir, 1) == "" || r.read(r.path("outbox", spool.AppliedName)) != before {
		t.Errorf("the rolled-back run wrote login report %q and changed the applied report (%v); want the login report and no applied one",
			r.reportFile(spool.LoginsDir, 1), r.read(r.path("outbox", spool.AppliedName)) != before)
	}
}

func TestALoginStepThatCannotFollowItsCursorStartsAtTheEndWithOneLostLine(t *testing.T) {
	otherSource := func(r *rig) {
		b, err := report.EncodeLoginState(report.LoginState{Cursor: report.Cursor{Inode: 7, Offset: 100}})
		must(r.t, err)
		r.write(r.path("state", "logins.json"), string(b))
	}
	for _, c := range []struct {
		name    string
		batches [][]string
		lose    func(r *rig, j *fakeJournal)
		after   time.Duration
		seq     int
	}{
		{"a cursor of another source", [][]string{nil}, func(r *rig, _ *fakeJournal) { otherSource(r) }, time.Minute, 1},
		{"a login state removed while the outbox holds its reports", [][]string{{certText("alice", 42)}, nil}, func(r *rig, _ *fakeJournal) {
			r.runAt(testNow.Add(time.Minute))
			must(r.t, os.Remove(r.path("state", "logins.json")))
		}, 2 * time.Minute, 2},
		{"a login state removed while the outbox holds only the applied report of enrol", [][]string{nil}, func(r *rig, _ *fakeJournal) {
			must(r.t, os.Remove(r.path("state", "logins.json")))
		}, time.Minute, 1},
		{"a cursor of another source whose first read fails", [][]string{nil}, func(r *rig, j *fakeJournal) {
			otherSource(r)
			j.err = errors.New("exit status 1")
			r.runAt(testNow.Add(10 * time.Second))
			j.err = nil
		}, time.Minute, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			j := journal(c.batches...).on(r)
			r.enrolled(testTenant)
			c.lose(r, j)
			r.runAt(testNow.Add(c.after))
			got, err := report.DecodeLoginState([]byte(r.read(r.path("state", "logins.json"))))
			if _, _, kinds := r.loginFacts(); err != nil || got.Cursor != (report.Cursor{Journal: tailCursor}) || !slices.Equal(kinds, []string{"login"}) {
				t.Fatalf("the run kept the cursor %+v (%v) and gave the login notices %v; want the journal's end and 1 lost line", got.Cursor, err, kinds)
			}
			if r.reportFile(spool.LoginsDir, c.seq) == "" {
				t.Fatalf("the run wrote no login report %d; want a report of the loss alone", c.seq)
			}
			if last := r.loginReport(c.seq); last.Lost != 1 || last.Logins.Len() != 0 {
				t.Errorf("login report %d has lost %d and %d logins; want a report of the loss alone", c.seq, last.Lost, last.Logins.Len())
			}
		})
	}
}

func TestALostLoginLineWaitsInTheLoginStateForTheNextAppliedReport(t *testing.T) {
	for _, c := range []struct {
		name string
		lose func(r *rig)
	}{
		{"a run whose applied report is not due", func(r *rig) { r.runAt(testNow.Add(10 * time.Second)) }},
		{"a run whose applied report waits for the key of sync", func(r *rig) {
			key := r.path("sync", spool.FetcherKeyName)
			pub := r.read(key)
			must(r.t, os.Remove(key))
			r.runAt(testNow.Add(time.Minute))
			r.write(key, pub)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			journal([]string{certText("Bad.User", 41), certText("alice", 42)}, nil).on(r)
			r.enrolled(testTenant)
			enrolled := r.read(r.path("outbox", spool.AppliedName))
			c.lose(r)
			if r.read(r.path("outbox", spool.AppliedName)) != enrolled || r.reportFile(spool.LoginsDir, 1) == "" {
				t.Fatalf("the run that lost the line changed the applied report (%v) and wrote login report %q; want neither changed and the report",
					r.read(r.path("outbox", spool.AppliedName)) != enrolled, r.reportFile(spool.LoginsDir, 1))
			}
			r.runAt(testNow.Add(time.Minute))
			_, _, shown := r.loginFacts()
			r.runAt(testNow.Add(2 * time.Minute))
			if _, _, after := r.loginFacts(); !slices.Equal(shown, []string{"login"}) || after != nil {
				t.Errorf("the next report has the login notices %v, and the one after it %v; want the lost line, then none", shown, after)
			}
		})
	}
}

func TestALoginReportCountsTheLossOfItsBatch(t *testing.T) {
	type counted struct {
		logins     int
		lost, prev uint64
	}
	lossy := append([]string{certText("Bad.User", 1)}, certTexts(2, hostreport.MaxBatch-1)...)
	for _, c := range []struct {
		name    string
		batches [][]string
		syslog  string
		runs    int
		want    []counted
	}{
		{"a batch with a loss and no login writes a report of the loss, which the next report names",
			[][]string{{certText("Bad.User", 1)}, {certText("alice", 2)}}, "", 2, []counted{{0, 1, 0}, {1, 0, 1}}},
		{"a run of 2 batches counts the loss in the first report only", [][]string{lossy, {certText("alice", 501)}}, "", 1,
			[]counted{{hostreport.MaxBatch - 1, 1, 0}, {1, 0, 1}}},
		{"a second batch with a loss and no login writes its own report after one with logins in the same run",
			[][]string{certTexts(1, hostreport.MaxBatch), {certText("Bad.User", 501)}}, "", 1, []counted{{hostreport.MaxBatch, 0, 0}, {0, 1, 1}}},
		{"a host that sends claim reports writes no login report of a loss", nil, "a line with no time\n", 1, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if c.batches != nil {
				journal(c.batches...).on(r)
			}
			r.enrolled(testTenant)
			if c.syslog != "" {
				r.write(r.loginLog.File, c.syslog)
			}
			for i := range c.runs {
				r.runAt(testNow.Add(time.Duration(i+1) * time.Minute))
			}
			var got []counted
			for seq := 1; r.reportFile(spool.LoginsDir, seq) != ""; seq++ {
				l := r.loginReport(seq)
				got = append(got, counted{l.Logins.Len(), l.Lost, l.PrevNonEmpty})
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("the login reports hold (logins, lost, prev_nonempty) %v; want %v", got, c.want)
			}
		})
	}
}

func TestADamagedLoginReportThatTheStateHasPassedStopsNoStep(t *testing.T) {
	r := newRig(t)
	journal([]string{certText("alice", 42)}).on(r)
	r.enrolled(testTenant)
	r.runAt(testNow.Add(time.Minute))
	r.write(r.path("outbox", spool.LoginsDir, "1.json"), "not a sealed report")
	r.runAt(testNow.Add(2 * time.Minute))
	if r.reportFile(spool.LoginsDir, 2) == "" || strings.Contains(r.errOut.String(), loginStepFailed) {
		t.Errorf("the next run wrote report 2 %q and told %q; want the report and no failure", r.reportFile(spool.LoginsDir, 2), r.errOut.String())
	}
}

func TestALoginReportIsDatedAfterTheOneBeforeWhenTheClockGoesBack(t *testing.T) {
	r := newRig(t)
	journal([]string{certText("alice", 42)}).on(r)
	r.enrolled(testTenant)
	r.write(r.path("state", "rolled-back.json"), "{}")
	r.runAt(testNow.Add(2 * time.Minute))
	r.runAt(testNow.Add(time.Minute))
	if one, two := r.loginReport(1), r.loginReport(2); two.TS <= one.TS {
		t.Errorf("report 2 has ts %d after report 1's %d; want it later", two.TS, one.TS)
	}
}
