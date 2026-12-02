//go:build unix

package syncd

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
)

func TestTheLoginCursorMovesOnlyPastWhatTheCoordinatorSettled(t *testing.T) {
	for _, c := range []struct {
		name       string
		answer     error
		cursor     string
		unreadable bool
		posts      []string
	}{
		{"out_of_range", failWith(connect.CodeOutOfRange), "", false, []string{"applied", "login 1", "login 2", "login 2", "login 3"}},
		{"invalid_argument", failWith(connect.CodeInvalidArgument), "", false, []string{"applied", "login 1", "login 2", "login 3"}},
		{"failed_precondition", failWith(connect.CodeFailedPrecondition), "", false, []string{"applied", "login 1", "login 2", "login 3"}},
		{"the client's invalid_argument for a response that does not decode", errUndecodable, "", false, []string{"applied", "login 1", "login 2", "login 2", "login 3"}},
		{"a cursor above every report", nil, "9", false, []string{"applied", "login 1", "login 2", "login 3"}},
		{"a report that sync may not read", nil, "", true, []string{"applied", "login 1", "login 3"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.unreadable && os.Geteuid() == 0 {
				t.Skip("root reads a file whatever its mode")
			}
			f := newFixture(t)
			k := newCoordinator(t)
			failed := false
			k.post = func(what string) error {
				if what == "login 2" && c.answer != nil && !failed {
					failed = true
					return c.answer
				}
				return nil
			}
			f.point(k)
			f.report("")
			for seq := range uint64(3) {
				f.login(seq + 1)
			}
			if c.unreadable {
				chmod(t, f.path("outbox", spool.LoginsDir, "2.json"), 0)
			}
			if c.cursor != "" {
				if err := os.WriteFile(f.path("sync", "posted-logins"), []byte(c.cursor), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, w := f.start()
			s.t.backoff = 0
			for range 2 {
				if _, err := s.round(t.Context(), w); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, posts := k.seen(); !slices.Equal(posts, c.posts) {
				t.Errorf("the coordinator got %q, want %q", posts, c.posts)
			}
		})
	}
}

const (
	docA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	docB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestARecordCopyWaitsForAnAcceptedReportThatNamesTheAppliedDocument(t *testing.T) {
	type round struct {
		hash   string
		refuse bool
		record bool
	}
	for _, c := range []struct {
		name   string
		rounds []round
		posts  []string
	}{
		{"an accepted report names the applied document", []round{{docA, false, true}}, []string{"applied", "record r1"}},
		{"the coordinator refused the report for good", []round{{docA, true, true}}, []string{"applied"}},
		{"the host has applied no document", []round{{"", false, true}}, []string{"applied"}},
		{"the accepted report names an earlier document", []round{{docA, false, false}, {docB, true, true}}, []string{"applied", "applied"}},
		{"no copy is written", []round{{docA, false, false}}, []string{"applied"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			var refuse bool
			k.post = func(what string) error {
				if what == "applied" && refuse {
					return failWith(connect.CodeFailedPrecondition)
				}
				return nil
			}
			f.point(k)
			s, w := f.start()
			for _, r := range c.rounds {
				refuse = r.refuse
				f.report(r.hash)
				if r.record {
					f.record("r1")
				}
				if _, err := s.round(t.Context(), w); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, posts := k.seen(); !slices.Equal(posts, c.posts) {
				t.Errorf("the coordinator got %q, want %q", posts, c.posts)
			}
		})
	}
}

func TestARecordCopyThatNoSealedReportCoversYetIsNotPostedUntilItIsReleased(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	f.point(k)
	f.report(docA)
	f.pendingRecord("r1")
	s, w := f.start()
	for i, want := range [][]string{{"applied"}, {"applied", "record r1"}} {
		if i == 1 {
			f.release()
		}
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		if _, _, posts := k.seen(); !slices.Equal(posts, want) {
			t.Fatalf("after round %d the coordinator got %q, want %q", i+1, posts, want)
		}
	}
}

func TestARecordCopyWaitsForTheNewCoordinatorsOwnAcceptance(t *testing.T) {
	f := newFixture(t)
	old, next := newCoordinator(t), newCoordinator(t)
	next.post = func(what string) error {
		if what == "applied" {
			return failWith(connect.CodeFailedPrecondition)
		}
		return nil
	}
	f.point(old)
	f.report(docA)
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	f.record("r1")
	f.point(next)
	f.report(docA)
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if _, _, posts := next.seen(); !slices.Equal(posts, []string{"applied"}) {
		t.Errorf("the new coordinator got %q, want only the report that it refused", posts)
	}
}

func TestARecordCopyIsPostedAgainUnlessTheCoordinatorSettledIt(t *testing.T) {
	stored := hostsyncv1.RecordVerdict_RECORD_VERDICT_STORED
	for _, c := range []struct {
		name     string
		answer   error
		verdicts []hostsyncv1.RecordVerdict
		posts    []string
	}{
		{"failed_precondition", failWith(connect.CodeFailedPrecondition), nil, []string{"applied", "record r1", "record r1", "record r2"}},
		{"invalid_argument", failWith(connect.CodeInvalidArgument), nil, []string{"applied", "record r1", "record r2"}},
		{"a refused verdict", nil, []hostsyncv1.RecordVerdict{hostsyncv1.RecordVerdict_RECORD_VERDICT_REFUSED}, []string{"applied", "record r1", "record r2"}},
		{"2 verdicts for 1 record", nil, []hostsyncv1.RecordVerdict{stored, stored}, []string{"applied", "record r1", "record r1", "record r2"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			failed := false
			k.post = func(what string) error {
				if what == "record r1" && c.answer != nil && !failed {
					failed = true
					return c.answer
				}
				return nil
			}
			k.verdicts = func(what string) []hostsyncv1.RecordVerdict {
				if what == "record r1" && c.verdicts != nil && !failed {
					failed = true
					return c.verdicts
				}
				return nil
			}
			f.point(k)
			f.report(docA)
			f.record("r1")
			f.record("r2")
			s, w := f.start()
			s.t.backoff = 0
			for range 2 {
				if _, err := s.round(t.Context(), w); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, posts := k.seen(); !slices.Equal(posts, c.posts) {
				t.Errorf("the coordinator got %q, want %q", posts, c.posts)
			}
		})
	}
}

func TestARecordCopyThatIsNoRevocationEnvelopeIsSkippedAndTheNextIsPosted(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	f.point(k)
	f.report(docA)
	f.record("r1")
	f.record("r2")
	f.record("r3")
	grants, err := wire.Encode(wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path("outbox", spool.RecordsDir, "2.json"), grants, 0o600); err != nil {
		t.Fatal(err)
	}
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if _, _, posts := k.seen(); !slices.Equal(posts, []string{"applied", "record r1", "record r3"}) || s.skipped != 1 {
		t.Errorf("the coordinator got %q and sync skipped %d; want the report and records 1 and 3, and 1 skipped", posts, s.skipped)
	}
}

func TestAReportReadWhileSyncJSONChangedGoesOnlyToTheNewCoordinator(t *testing.T) {
	f := newFixture(t)
	old, next := newCoordinator(t), newCoordinator(t)
	f.point(old)
	f.report("")
	s, w := f.start()
	s.afterReport = func() { f.point(next) }
	if e, err := s.round(t.Context(), w); e != endConfig || err != nil {
		t.Fatalf("the round ended on %q, %v; want it to start again", e, err)
	}
	s.afterReport = nil
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	_, _, before := old.seen()
	_, _, after := next.seen()
	if len(before) != 0 || !slices.Equal(after, []string{"applied"}) {
		t.Errorf("the old coordinator got %q and the new one %q; want nothing and the report", before, after)
	}
}

func TestAFailingReportHoldsBackOnlyItsOwnKind(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.post = func(what string) error {
		if what == "login 1" {
			return failWith(connect.CodeUnavailable)
		}
		return nil
	}
	k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		if req.After != nil {
			return &hostsyncv1.FetchResponse{}, nil
		}
		return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}, nil
	}
	f.point(k)
	f.report("")
	f.login(1)
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatalf("the round gave %v", err)
	}
	if r := f.drain(); len(r.Items) != 1 || r.Items[0].Kind != wire.KindGrants {
		t.Errorf("apply read %d files; want the grants document", len(r.Items))
	}
}

func TestAnUnauthenticatedPostIsAWarningUnlessAPendingJoinWaitsForThePublish(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		want    string
	}{
		{name: "a server that holds a pending join", pending: true, want: "level=INFO"},
		{name: "a server that holds none", want: "level=WARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.post = func(string) error { return failWith(connect.CodeUnauthenticated) }
			f.point(k)
			f.report("")
			if tc.pending {
				o := wire.JoinOutcome{SID: bytes.Repeat([]byte{1}, wire.JoinSIDSize), TA: bytes.Repeat([]byte{4}, wire.JoinTagSize)}
				if err := f.apply.WriteJoinOutcome(o); err != nil {
					t.Fatal(err)
				}
			}
			s, w := f.start()
			var logs bytes.Buffer
			s.Log = slog.New(slog.NewTextHandler(&logs, nil))
			_, _ = s.round(t.Context(), w)
			lines := strings.Split(logs.String(), "\n")
			i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "posting failed") })
			if i < 0 || !strings.Contains(lines[i], tc.want) {
				t.Errorf("sync logged %q; want the failed post at %s", logs.String(), tc.want)
			}
		})
	}
}

func TestARoundPostsAtMostItsShareOfAQueueBeforeItFetches(t *testing.T) {
	const backlog = maxPostsPerRound + 6
	for _, c := range []struct {
		name  string
		write func(f *fixture)
	}{
		{"logins", func(f *fixture) {
			for seq := range uint64(backlog) {
				f.login(seq + 1)
			}
		}},
		{"approvals", func(f *fixture) { f.writeApprovals(backlog) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			postsAtFetch := make(chan int, 1)
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				_, _, posts := k.seen()
				select {
				case postsAtFetch <- len(posts):
				default:
				}
				return &hostsyncv1.FetchResponse{}, nil
			}
			f.point(k)
			f.report("")
			c.write(f)
			f.loop()
			if got, want := <-postsAtFetch, 1+maxPostsPerRound; got != want {
				t.Errorf("%s: the first Fetch came after %d posts, want the applied report and %d", c.name, got, maxPostsPerRound)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, _, posts := k.seen(); len(posts) >= 1+backlog {
					return
				}
				if time.Now().After(deadline) {
					_, _, posts := k.seen()
					t.Fatalf("%s: the coordinator had %d posts in 5 s, want %d", c.name, len(posts), 1+backlog)
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}
