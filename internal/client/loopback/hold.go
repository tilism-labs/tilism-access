package loopback

import (
	"context"
	"errors"
)

// ErrSecondRequest is a request that the route read and that is no repeat of the first, while the run works on the first.
// The state is in an address that another user of the machine may read, so a race usually shows as such a request, and
// the run ends with every request answered [Ended].
var ErrSecondRequest = errors.New("loopback: a second browser asked for the same sign-in")

// Work is what a run does with the first request that its route read. Its ctx ends with [ErrSecondRequest] as its cause
// when a second request comes, and its answer is given to the first request and every repeat, whatever its error.
type Work func(ctx context.Context, first *Request) (Answer, error)

// Hold waits for the first request of l, runs work on it, holds each repeat open meanwhile, and answers the first and its
// repeats with work's answer. A second request that is no repeat, or the end of ctx, cancels work's ctx, waits for work,
// answers every request [Ended], and returns [ErrSecondRequest] or ctx's cause. A zero answer from work is [Ended], so no
// request is left unanswered.
func Hold(ctx context.Context, l *Listener, work Work) (*Request, Answer, error) {
	var first *Request
	select {
	case first = <-l.requests:
	case <-ctx.Done():
		return nil, Answer{}, context.Cause(ctx)
	}
	wctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	type result struct {
		a   Answer
		err error
	}
	done := make(chan result, 1)
	go func() {
		a, err := work(wctx, first)
		done <- result{a, err}
	}()
	held := []*Request{first}
	answerAll := func(a Answer) {
		for _, r := range held {
			r.Answer(a)
		}
	}
	end := func(cause error) (*Request, Answer, error) {
		stop(cause)
		<-done
		answerAll(Ended)
		return first, Ended, cause
	}
	for {
		select {
		case r := <-done:
			if r.a == (Answer{}) {
				r.a = Ended
			}
			answerAll(r.a)
			return first, r.a, r.err
		case next := <-l.requests:
			if next.Repeats(first) {
				held = append(held, next)
				continue
			}
			held = append(held, next)
			return end(ErrSecondRequest)
		case <-ctx.Done():
			return end(context.Cause(ctx))
		}
	}
}
