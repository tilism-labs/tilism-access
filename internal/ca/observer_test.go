package ca

import (
	"cmp"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

type recordingObserver struct {
	mu     sync.Mutex
	events []string
}

func (o *recordingObserver) add(format string, args ...any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, fmt.Sprintf(format, args...))
}

func (o *recordingObserver) Judged(out Outcome)        { o.add("judged %s", out) }
func (o *recordingObserver) Called(proc, code string)  { o.add("%s %s", proc, code) }
func (o *recordingObserver) LeaseHeld(d time.Duration) { o.add("held %s", d) }
func (o *recordingObserver) RecordPass(p Pass, err error) {
	o.add("pass admitted %d ignored %v failed %v", p.Admitted, p.IgnoredBy, err != nil)
}

func (o *recordingObserver) got() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return fmt.Sprint(o.events)
}

func TestRelayReportsItsVerdictsCallsAndLeaseToTheObserver(t *testing.T) {
	for _, row := range []struct {
		name  string
		edit  func(s *relaySetup)
		steps int
		gap   time.Duration
		later func(s *relaySetup)
		want  string
	}{
		{name: "a job that is issued", edit: func(*relaySetup) {}, steps: 1,
			want: "[Lease ok Poll ok judged issued PostResult ok]"},
		{name: "a job that check 6 refuses", edit: func(s *relaySetup) { s.revs = revokedIf(true) }, steps: 1,
			want: "[Lease ok Poll ok judged refused PostResult ok]"},
		{name: "a second step 25 s after the first", edit: func(*relaySetup) {}, steps: 2,
			want: "[Lease ok Poll ok judged issued PostResult ok Lease ok held 25s Poll ok]"},
		{name: "a second step after the window has lapsed", edit: func(*relaySetup) {}, steps: 2, gap: 70 * time.Second,
			want: "[Lease ok Poll ok judged issued PostResult ok Lease ok held 55s Poll ok]"},
		{name: "a lease that another CA holds", edit: func(s *relaySetup) { s.co.takeLease(otherLease) }, steps: 1,
			want: "[Lease failed_precondition]"},
		{name: "a lease that another CA takes 25 s after the grant", edit: func(*relaySetup) {}, steps: 2,
			later: func(s *relaySetup) { s.co.takeLease(otherLease) },
			want:  "[Lease ok Poll ok judged issued PostResult ok Lease failed_precondition held 25s]"},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t, askJob(t, askN(1)))
			obs := &recordingObserver{}
			s.obs = obs
			row.edit(s)
			r := s.start(t)
			for i := range row.steps {
				if i > 0 {
					s.clock.add(cmp.Or(row.gap, 25*time.Second))
					if row.later != nil {
						row.later(s)
					}
				}
				_ = r.step(t.Context())
			}
			if got := obs.got(); got != row.want {
				t.Errorf("the observer got %s; want %s", got, row.want)
			}
		})
	}
}

func TestRecordsReportEachPassToTheObserver(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	obs := &recordingObserver{}
	pages := &pagedRecords{[]*commonv1.Entry{entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), ID: "agent-m"}), readKey)}}
	r := NewRecords(pages, v, quiet).WithObserver(obs)
	if err := r.update(t.Context(), d, epoch); err != nil {
		t.Fatal(err)
	}
	r.pages = &failingPages{err: errors.New("the coordinator is down")}
	if err := r.update(t.Context(), d, epoch.Add(time.Minute)); err == nil {
		t.Fatal("a pass over failing pages succeeded")
	}
	if got, want := obs.got(), "[pass admitted 1 ignored map[] failed false pass admitted 0 ignored map[] failed true]"; got != want {
		t.Errorf("the observer got %s; want %s", got, want)
	}
}

func TestCodeOfLabelsOnlyTheCodesThatTheSpecNames(t *testing.T) {
	for _, row := range []struct {
		name string
		err  error
		want string
	}{
		{"no error", nil, "ok"},
		{"a code of the spec", connect.NewError(connect.CodeUnavailable, "down"), "unavailable"},
		{"a code of the spec in a wrapped error", fmt.Errorf("lease: %w", connect.NewError(connect.CodeFailedPrecondition, "")), "failed_precondition"},
		{"a code that the spec does not name", connect.NewError(connect.CodeCanceled, ""), "other"},
		{"a code that no one defines", connect.NewError(connect.Code(4000000), ""), "other"},
		{"an error that is not a Connect error", errors.New("dial"), "other"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := codeOf(row.err); got != row.want {
				t.Errorf("codeOf = %q; want %q", got, row.want)
			}
		})
	}
}
