package approver

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math/big"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	backoffMin = time.Second
	backoffMax = time.Minute
	// absentPoll is the wait while no delegation lets the key sign, which the owner may put right at any time. It is no
	// backoff, because the coordinator is answering.
	absentPoll = time.Minute
	// jitterShare is how much of a backoff the jitter may take off, so that approvers that failed together do not retry
	// together and the wait never passes [backoffMax].
	jitterShare = 0.25
	jitterSteps = 1 << 20
)

type loop struct {
	pass   func(context.Context, time.Time) (Tally, error)
	poll   time.Duration
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	jitter func() float64
	log    *slog.Logger
}

func newLoop(pass func(context.Context, time.Time) (Tally, error), poll time.Duration, now func() time.Time, log *slog.Logger) *loop {
	return &loop{pass: pass, poll: poll, now: now, sleep: sleep, jitter: randomFraction, log: log}
}

// randomFraction comes from crypto/rand, which the repo allows alone. A read that fails gives 0, which is no jitter and a
// valid wait.
func randomFraction() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(jitterSteps))
	if err != nil {
		return 0
	}
	return float64(n.Int64()) / jitterSteps
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// run returns nil when ctx ends, an [approvaljournal.ErrJournal], or at the first pass that verifies a policy with no delegation for the key or no
// cert kind, even after failed passes. Later those are waited for ([absentPoll]), and a coordinator that does not answer is waited for with a
// [backoff] and never ends the approver.
func (l *loop) run(ctx context.Context) error {
	var logged string
	failed := 0
	answered := false // a pass has verified a policy: the first such pass is the one that can end the approver
	for {
		_, err := l.pass(ctx, l.now())
		wait := l.poll
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // a pass that ends with its context ending is the clean stop, whatever it returned
		case errors.Is(err, approvaljournal.ErrJournal):
			return err
		case err == nil:
			failed, answered = 0, true
		case !answered && noDelegation(err):
			return err
		case noDelegation(err):
			failed, wait = 0, absentPoll
		case errors.Is(err, policydoc.ErrExpired) || connect.CodeOf(err) == connect.CodeUnauthenticated:
			// Neither verifies a policy that lists or omits the key, so a later answer that does still decides the start.
			failed, wait = 0, absentPoll
		default:
			failed++
			wait = backoff(failed, l.jitter())
		}
		logged = l.note(logged, err)
		if l.sleep(ctx, wait) != nil {
			return nil //nolint:nilerr // the only error of a sleep is its context ending, which is the clean stop
		}
	}
}

// note logs err when it differs from the last one logged, and the recovery when the pass is well again. A coordinator that
// is down answers the same error on every pass, so the log holds 1 line for it.
func (l *loop) note(logged string, err error) string {
	switch {
	case err == nil && logged != "":
		l.log.Info("the pass succeeds again")
		return ""
	case err == nil || err.Error() == logged:
		return logged
	}
	level := slog.LevelError
	if connect.CodeOf(err) != connect.CodeUnknown {
		level = slog.LevelWarn
	}
	l.log.Log(context.Background(), level, "the pass fails", slog.String("error", err.Error()))
	return err.Error()
}

func noDelegation(err error) bool {
	return errors.Is(err, approval.ErrUntrustedKey) || errors.Is(err, policydoc.ErrScope)
}

// backoff is the wait after the nth failed pass in a row, for n of 1 or more: [backoffMin] doubling to [backoffMax], less
// a share that jitter, in [0, 1), picks.
func backoff(n int, jitter float64) time.Duration {
	d := min(backoffMin<<(min(n, 7)-1), backoffMax) // the 7th wait would be 64 s, over the cap, so a larger shift is never needed
	return d - time.Duration(float64(d)*jitterShare*jitter)
}
