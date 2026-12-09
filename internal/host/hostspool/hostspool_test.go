//go:build unix

package hostspool

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/nonettest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Fixtures go through rootowned, which refuses /tmp, so they live in a trusted root.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostspool tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const build = "v1-test"

var now = time.Unix(1_800_000_000, 0)

func TestImportsNoNetworkClientPackage(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "github.com/tilism-labs/tilism-access/internal/host/spool")
}

func TestOwnFilesImportNoSocketPackage(t *testing.T) {
	nonettest.NoSocketImports(t, "github.com/tilism-labs/tilism-access/internal/host/spool")
}

type fixture struct {
	base string
	l    spool.Layout
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{base: t.TempDir(), l: spool.Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()}}
	if err := unix.Chmod(f.base, spool.BaseMode); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]uint32{"inbox": spool.InboxMode, "outbox": spool.OutboxMode, "state": spool.StateMode} {
		if err := os.Mkdir(filepath.Join(f.base, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Chmod(filepath.Join(f.base, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) open(t *testing.T, c Checker) *Transport {
	t.Helper()
	tr, err := Open(f.base, f.l, build, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	return tr
}

func (f *fixture) put(t *testing.T, k wire.Kind, object string) {
	t.Helper()
	f.putBuild(t, build, k, object)
}

func (f *fixture) putBuild(t *testing.T, b string, k wire.Kind, object string) {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: b, Kind: k, Object: []byte(object), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.base, "inbox", string(k)+"-"+object), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

var goodConfig = spool.SyncConfig{CoordinatorPin: "pin", CoordinatorURL: "https://coordinator.example.com", Server: "host.example.com",
	Tenant: "00000000-0000-4000-8000-000000000001"}

type fake struct {
	applied    []string
	handed     []verify.Outcome
	records    []verify.Signed
	verdicts   []verify.RecordVerdict
	proofs     []error
	wantNonces []string

	syncErr     error
	checkErr    error
	grantsErr   error
	refuseAll   bool
	recordErrs  []error
	needs       map[string]string
	expectNonce []string
	early       bool
	run         func(context.Context)
	checked     []int
	reported    time.Time

	policyIn  []PolicyIn
	policyOut PolicyOut
	policyErr error
	policyAt  int

	requests []wire.Envelope
}

func (c *fake) Grants(_ context.Context, raw []byte, _ [][]byte, _ time.Time) (verify.GrantsVerdict, error) {
	switch need := c.needs[string(raw)]; {
	case c.checkErr != nil:
		return verify.GrantsVerdict{}, c.checkErr
	case c.refuseAll:
		return verify.GrantsVerdict{Verdict: verify.Verdict{Outcome: verify.Refused, Reason: bundle.ErrScope}}, nil
	case need == "never" || (need != "" && !slices.Contains(c.applied, need)):
		return verify.GrantsVerdict{Verdict: verify.Verdict{Outcome: verify.Deferred, Reason: bundle.ErrChain}}, nil
	}
	return verify.GrantsVerdict{Verdict: verify.Verdict{Outcome: verify.Accepted}}, nil
}

func (c *fake) Records(_ context.Context, round []verify.Signed, _, reported time.Time) ([]verify.RecordVerdict, error) {
	c.checked, c.reported = append(c.checked, len(c.applied)), reported
	verdicts := make([]verify.RecordVerdict, len(round))
	for i := range verdicts {
		verdicts[i].Verdict = verify.Verdict{Outcome: verify.Accepted}
		if c.refuseAll {
			verdicts[i].Verdict = verify.Verdict{Outcome: verify.Refused, Reason: bundle.ErrScope}
		}
	}
	return verdicts, nil
}

func (c *fake) SyncProof(_ context.Context, _, _ []byte, want verify.Expect) (bundle.SyncProof, error) {
	c.wantNonces = want.Nonces
	if c.syncErr != nil {
		return bundle.SyncProof{}, c.syncErr
	}
	return bundle.SyncProof{}, verify.ErrNotSync
}

func (c *fake) Sink() Sink { return (*sink)(c) }

type sink fake

func (s *sink) Ahead(run func(context.Context)) { s.run = run }

func (s *sink) Grants(ctx context.Context, v verify.GrantsVerdict, g verify.Signed) (verify.Verdict, error) {
	s.handed = append(s.handed, v.Outcome)
	if s.grantsErr != nil {
		return v.Verdict, s.grantsErr
	}
	if v.Outcome == verify.Accepted {
		if s.early {
			s.run(ctx)
			s.run(ctx)
		}
		s.applied = append(s.applied, string(g.Raw))
	}
	return v.Verdict, nil
}

func (s *sink) Records(_ context.Context, round []verify.Signed, vs []verify.RecordVerdict) []error {
	s.records, s.verdicts = round, vs
	return s.recordErrs
}

func (s *sink) Expect(context.Context) (verify.Expect, error) {
	return verify.Expect{Nonces: s.expectNonce}, nil
}

func (s *sink) Sync(_ context.Context, _ bundle.SyncProof, err error) error {
	s.proofs = append(s.proofs, err)
	return nil
}

func (s *sink) Policy(_ context.Context, in PolicyIn) (PolicyOut, error) {
	s.policyIn, s.policyAt = append(s.policyIn, in), len(s.applied)
	return s.policyOut, s.policyErr
}

func (s *sink) Requests(items []wire.Envelope) { s.requests = append(s.requests, items...) }

func TestPullAppliesGrantsInChainOrderAndCountsWhatStaysDeferred(t *testing.T) {
	f := newFixture(t)
	c := &fake{needs: map[string]string{"g1": "g0", "g2": "g1", "g3": "g2", "g4": "g3", "g5": "g4", "orphan": "never"}}
	for _, g := range []string{"g5", "g3", "g1", "g4", "g0", "g2", "orphan"} {
		f.put(t, wire.KindGrants, g)
	}
	f.putBuild(t, "another-build", wire.KindGrants, "g9")
	p, err := f.open(t, c).Pull(t.Context(), now, goodConfig, c.Sink())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"g0", "g1", "g2", "g3", "g4", "g5"}; !slices.Equal(c.applied, want) {
		t.Errorf("applied %v, want %v", c.applied, want)
	}
	if p.Grants[verify.Accepted] != 6 || p.Grants[verify.Deferred] != 1 || p.Inbox.Refused[spool.RefusedBuild] != 1 || p.Inbox.Items != nil {
		t.Errorf("pulled %+v, want 6 accepted, 1 deferred and 1 file of another build", p)
	}
	if slices.Contains(c.handed, verify.Deferred) {
		t.Errorf("the sink was handed outcomes %v, and a Deferred document must never reach it", c.handed)
	}
	if _, err := os.Stat(filepath.Join(f.base, spool.SyncConfigName)); err != nil {
		t.Errorf("the sync config was not written: %v", err)
	}
}

func TestPullChecksRecordsProofsAndRequestsWhateverAnEarlierStageDid(t *testing.T) {
	for _, c := range []struct {
		name    string
		cfg     spool.SyncConfig
		fake    fake
		wantErr bool
	}{
		{"the check of a document cannot run", goodConfig, fake{checkErr: errors.New("no ssh-keygen")}, true},
		{"the sink fails on an accepted document", goodConfig, fake{grantsErr: errors.New("apply failed")}, true},
		{"every document is refused", goodConfig, fake{refuseAll: true}, false},
		{"the sync config is not usable", spool.SyncConfig{}, fake{}, true},
		{"the host has applied no grants document", goodConfig, fake{syncErr: verify.ErrNoApplied}, false},
		{"the sink fails on the policy pass", goodConfig, fake{policyErr: errors.New("the follower's record is damaged")}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.put(t, wire.KindGrants, "g")
			f.put(t, wire.KindRevocation, "r")
			f.put(t, wire.KindSync, "s")
			f.put(t, wire.KindRequest, "q")
			_, err := f.open(t, &c.fake).Pull(t.Context(), now, c.cfg, c.fake.Sink())
			if (err != nil) != c.wantErr {
				t.Errorf("Pull gave %v, want an error: %t", err, c.wantErr)
			}
			if len(c.fake.records) != 1 || len(c.fake.verdicts) != 1 || len(c.fake.proofs) != 1 ||
				len(c.fake.requests) != 1 || string(c.fake.requests[0].Object) != "q" {
				t.Errorf("the sink got %d records, %d verdicts, %d proofs and the requests %v, want 1 of each and the request q",
					len(c.fake.records), len(c.fake.verdicts), len(c.fake.proofs), c.fake.requests)
			}
		})
	}
}

func TestPullRunsTheRecordsStageOnceWhereTheSinkRunsIt(t *testing.T) {
	for _, c := range []struct {
		name  string
		early bool
		want  []int
	}{
		{"the sink runs it twice before each of 2 documents", true, []int{0}},
		{"the sink never runs it", false, []int{2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			fk := &fake{early: c.early, needs: map[string]string{"g1": "g0"}}
			f.put(t, wire.KindGrants, "g0")
			f.put(t, wire.KindGrants, "g1")
			f.put(t, wire.KindRevocation, "r")
			p, err := f.open(t, fk).Pull(t.Context(), now, goodConfig, fk.Sink())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(fk.checked, c.want) || len(fk.records) != 1 || p.Records[verify.Accepted] != 1 {
				t.Errorf("records checked with %v documents applied, %d handed to the sink, %d counted; want %v, 1 and 1",
					fk.checked, len(fk.records), p.Records[verify.Accepted], c.want)
			}
		})
	}
}

func TestDeliverCountsAnObjectAsFailedWhenNoVerdictReachedItOrTheSinkCouldNotCarryItOut(t *testing.T) {
	for _, c := range []struct {
		name            string
		fake            fake
		grants, records Tally
		refusals        int
	}{
		{"every object is carried out", fake{}, Tally{verify.Accepted: 1}, Tally{verify.Accepted: 2}, 0},
		{"the check of a document cannot run", fake{checkErr: errors.New("no ssh-keygen")}, Tally{Failed: 1}, Tally{verify.Accepted: 2}, 0},
		{"the publish of an accepted document fails", fake{grantsErr: errors.New("apply failed")}, Tally{Failed: 1}, Tally{verify.Accepted: 2}, 0},
		{"1 record is not kept", fake{recordErrs: []error{nil, errors.New("disk full")}}, Tally{verify.Accepted: 1}, Tally{verify.Accepted: 1, Failed: 1}, 0},
		{"every object is refused", fake{refuseAll: true}, Tally{verify.Refused: 1}, Tally{verify.Refused: 2}, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			res := spool.Result{Items: []wire.Envelope{{Kind: wire.KindGrants, Object: []byte("g")}, {Kind: wire.KindRevocation, Object: []byte("r1")},
				{Kind: wire.KindRevocation, Object: []byte("r2")}}}
			p, err := f.open(t, &c.fake).Deliver(t.Context(), now, res, c.fake.Sink())
			if (len(c.fake.recordErrs) > 0 || c.fake.checkErr != nil || c.fake.grantsErr != nil) != (err != nil) {
				t.Errorf("Deliver gave %v", err)
			}
			counted := func(t Tally) Tally {
				t = maps.Clone(t)
				maps.DeleteFunc(t, func(_ verify.Outcome, n int) bool { return n == 0 })
				return t
			}
			if !maps.Equal(counted(p.Grants), c.grants) || !maps.Equal(counted(p.Records), c.records) || len(p.Refusals) != c.refusals {
				t.Errorf("delivered grants %v and records %v with %d refusals; want %v, %v and %d", p.Grants, p.Records, len(p.Refusals), c.grants, c.records, c.refusals)
			}
		})
	}
}

func TestPullGivesTheRecordsCheckTheMarkOfTheLastReport(t *testing.T) {
	const reportedMark = 1_799_000_000
	digest, err := bundle.DigestOf(bundle.Grants{Tenant: "a1.example.test", Server: "s1"}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	in := report.Applied{Host: "s1", Build: build, Records: digest, Mark: reportedMark,
		FetcherKey: []byte("ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA== testvectors-ecdsa-p384\n")}
	for _, c := range []struct {
		name   string
		report bool
		want   time.Time
	}{
		{"the outbox holds a report", true, time.Unix(reportedMark, 0)},
		{"the outbox holds none", false, time.Time{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			fk := &fake{}
			tr := f.open(t, fk)
			if c.report {
				seal := func(string, []byte) ([]byte, error) { return []byte("sig"), nil }
				if err := tr.Report(t.Context(), seal, func(p report.Publisher) error { return p.Applied(in, now) }); err != nil {
					t.Fatal(err)
				}
			}
			f.put(t, wire.KindRevocation, "r")
			if _, err := tr.Pull(t.Context(), now, goodConfig, fk.Sink()); err != nil {
				t.Fatal(err)
			}
			if !fk.reported.Equal(c.want) {
				t.Errorf("the records check was given %v, want %v", fk.reported, c.want)
			}
		})
	}
}

func TestPullChecksAProofAgainstTheNoncesTheSpoolHolds(t *testing.T) {
	f := newFixture(t)
	c := &fake{expectNonce: []string{"not-the-spools"}}
	tr := f.open(t, c)
	nonce, err := spool.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	err = tr.Report(t.Context(), nil, func(p report.Publisher) error { return p.Out.WriteApplied([]byte("report"), nonce, now.Unix()) })
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, wire.KindSync, "s")
	if _, err := tr.Pull(t.Context(), now, goodConfig, c.Sink()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.wantNonces, []string{nonce}) {
		t.Errorf("the proof was checked against %v, want the spool's %v", c.wantNonces, []string{nonce})
	}
}

func TestReportAndTidyWaitForTheReportsLock(t *testing.T) {
	f := newFixture(t)
	first, second := f.open(t, &fake{}), f.open(t, &fake{})
	ran := false
	err := first.Report(t.Context(), nil, func(report.Publisher) error {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		for name, call := range map[string]func() error{
			"Report": func() error {
				return second.Report(ctx, nil, func(report.Publisher) error { ran = true; return nil })
			},
			"Tidy": func() error { _, err := second.Tidy(ctx, now); return err },
		} {
			if err := call(); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s with the lock held gave %v, want the deadline", name, err)
			}
		}
		return nil
	})
	if err != nil || ran {
		t.Errorf("the first writer gave %v, and the second wrote: %t", err, ran)
	}
}

func TestTidyRemovesACrashedWritersTempFileAndAnOldLoginAndClaimsReport(t *testing.T) {
	f := newFixture(t)
	tr := f.open(t, &fake{})
	for seq := range uint64(2) {
		if err := tr.sp.WriteLogins(seq+1, []byte("report")); err != nil {
			t.Fatal(err)
		}
		if err := tr.sp.WriteClaims(seq+1, []byte("report")); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-8 * 24 * time.Hour)
	login := filepath.Join(f.base, "outbox", spool.LoginsDir, "1.json")
	claims := filepath.Join(f.base, "outbox", spool.ClaimsDir, "1.json")
	for _, p := range []string{login, claims} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	temp := filepath.Join(f.base, "state", ".applied.json.0123456789abcdef")
	if err := os.WriteFile(temp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Tidy(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{login, claims, temp} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
}

func TestTidyPrunesTheRecordCopiesBeyondTheNewest256(t *testing.T) {
	f := newFixture(t)
	tr := f.open(t, &fake{})
	for range 257 {
		if err := tr.QueueRecord(t.Context(), verify.Signed{Raw: []byte("a record"), Sigs: [][]byte{[]byte("sig")}}); err != nil {
			t.Fatal(err)
		}
		if err := tr.sp.ReleaseRecords(); err != nil {
			t.Fatal(err)
		}
	}
	if pruned, err := tr.Tidy(t.Context(), now); pruned != 1 || err != nil {
		t.Fatalf("Tidy pruned %d record copies (%v), want 1", pruned, err)
	}
	names, err := os.ReadDir(filepath.Join(f.base, "outbox", spool.RecordsDir))
	if err != nil || len(names) != 256 {
		t.Errorf("the records directory holds %d files (%v), want 256", len(names), err)
	}
	raw, err := os.ReadFile(filepath.Join(f.base, "outbox", spool.RecordsDir, "257.json"))
	if e, perr := wire.Parse(raw); err != nil || perr != nil || e.Build != build {
		t.Errorf("the newest copy is %q (%v), parsed %v; want an envelope of build %q", raw, err, perr, build)
	}
}
