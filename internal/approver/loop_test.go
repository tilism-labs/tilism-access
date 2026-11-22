package approver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func scripted(t *testing.T, script []error, poll time.Duration) (passes int, waits []time.Duration, logs string, err error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	l := newLoop(func(context.Context, time.Time) (Tally, error) {
		if passes == len(script) {
			cancel()
			return Tally{}, nil
		}
		passes++
		return Tally{}, script[passes-1]
	}, poll, func() time.Time { return epoch }, slog.New(slog.NewTextHandler(&out, nil)))
	l.jitter = func() float64 { return 0 }
	l.sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	err = l.run(ctx)
	return passes, waits, out.String(), err
}

func TestLoopWaitsAndStopsAsTheFailureModesSay(t *testing.T) {
	const poll = 5 * time.Second
	down := connect.NewError(connect.CodeUnavailable, "")
	noKey := fmt.Errorf("approver: %w", approval.ErrUntrustedKey)
	noCert := fmt.Errorf("approver: %w", policydoc.ErrScope)
	for _, row := range []struct {
		name   string
		script []error
		waits  []time.Duration
		ends   error
	}{
		{name: "a pass that works", script: []error{nil, nil}, waits: []time.Duration{poll, poll}},
		{name: "a coordinator that does not answer, from the first pass", script: []error{down, down, down}, waits: []time.Duration{backoff(1, 0), backoff(2, 0), backoff(3, 0)}},
		{name: "a pass that works after a coordinator that did not answer", script: []error{down, down, nil, down}, waits: []time.Duration{backoff(1, 0), backoff(2, 0), poll, backoff(1, 0)}},
		{name: "a key that no delegation lists, at the first pass", script: []error{noKey}, ends: approval.ErrUntrustedKey},
		{name: "a delegation without the cert kind, at the first pass", script: []error{noCert}, ends: policydoc.ErrScope},
		{name: "a key that no delegation lists, at the first pass that the coordinator answers", script: []error{down, down, noKey}, waits: []time.Duration{backoff(1, 0), backoff(2, 0)}, ends: approval.ErrUntrustedKey},
		{name: "a key that no delegation lists, after a pass that worked", script: []error{nil, noKey, nil}, waits: []time.Duration{poll, absentPoll, poll}},
		{name: "a delegation that has expired", script: []error{nil, fmt.Errorf("approver: %w", policydoc.ErrExpired)}, waits: []time.Duration{poll, absentPoll}},
		{name: "a coordinator that refuses the token", script: []error{nil, connect.NewError(connect.CodeUnauthenticated, "")}, waits: []time.Duration{poll, absentPoll}},
		{name: "a key that no delegation lists, after a first pass whose token the coordinator refused", script: []error{connect.NewError(connect.CodeUnauthenticated, ""), noKey}, waits: []time.Duration{absentPoll}, ends: approval.ErrUntrustedKey},
		{name: "a journal that cannot be written, after a pass that worked", script: []error{nil, fmt.Errorf("%w: disk full", approvaljournal.ErrJournal)}, waits: []time.Duration{poll}, ends: approvaljournal.ErrJournal},
	} {
		t.Run(row.name, func(t *testing.T) {
			passes, waits, _, err := scripted(t, row.script, poll)
			if !errors.Is(err, row.ends) {
				t.Errorf("run = %v; want %v", err, row.ends)
			}
			if !slices.Equal(waits, row.waits) {
				t.Errorf("waits = %v after %d passes; want %v", waits, passes, row.waits)
			}
		})
	}
}

func TestBackoffDoublesFromOneSecondToAMinuteAndJitterOnlyShortensIt(t *testing.T) {
	for _, row := range []struct {
		n      int
		jitter float64
		want   time.Duration
	}{
		{1, 0, time.Second},
		{2, 0, 2 * time.Second},
		{6, 0, 32 * time.Second},
		{7, 0, time.Minute},
		{8, 0, time.Minute},
		{1 << 20, 0, time.Minute},
		{1, 0.5, 875 * time.Millisecond},
		{7, 0.5, 52*time.Second + 500*time.Millisecond},
	} {
		if got := backoff(row.n, row.jitter); got != row.want {
			t.Errorf("backoff(%d, %v) = %v; want %v", row.n, row.jitter, got, row.want)
		}
	}
}

func TestLoopLogsAFailureOnceAndTheRecoveryOnce(t *testing.T) {
	down := connect.NewError(connect.CodeUnavailable, "")
	_, _, logs, _ := scripted(t, []error{down, down, down, nil}, time.Second)
	if lines := strings.Count(logs, "\n"); lines != 2 || !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "level=INFO") {
		t.Errorf("the log has %d lines, want 1 warning and 1 recovery:\n%s", lines, logs)
	}
}
