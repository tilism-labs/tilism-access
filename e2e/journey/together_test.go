package journey

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTogetherCancelsTheOthersAtTheFirstError(t *testing.T) {
	boom := errors.New("boom")
	ended := make(chan error, 1)
	waits := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			ended <- ctx.Err()
			return ctx.Err()
		case <-time.After(10 * time.Second):
			ended <- nil
			return nil
		}
	}
	start := time.Now()
	err := Together(t.Context(), func(context.Context) error { return boom }, waits)
	if !errors.Is(err, boom) || !errors.Is(err, context.Canceled) {
		t.Errorf("Together returned %v, want the failure joined with the cancel that it caused", err)
	}
	if got := <-ended; !errors.Is(got, context.Canceled) || time.Since(start) > time.Second {
		t.Errorf("the other run ended with %v after %v, want its context cancelled within 1 s", got, time.Since(start))
	}
}

func TestTogetherWaitsForEveryRunAndReturnsNilWhenAllSucceed(t *testing.T) {
	var done [2]bool
	err := Together(t.Context(),
		func(context.Context) error { time.Sleep(50 * time.Millisecond); done[0] = true; return nil },
		func(context.Context) error { done[1] = true; return nil })
	if err != nil || done != [2]bool{true, true} {
		t.Errorf("Together = %v with runs done %v, want nil after both", err, done)
	}
}
