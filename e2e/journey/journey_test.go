package journey

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// No test of this package is named TestJourney..., because `make floor` runs every top-level TestJourney* test under e2e/
// as a real journey against a coordinator.
func TestRunnerNamesTheFailingStep(t *testing.T) {
	boom := errors.New("boom")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	for _, c := range []struct {
		name     string
		failAt   int
		act      func(context.Context) error
		deadline time.Duration
		wantErr  string
		wantIs   error
		wantRan  []string
	}{
		{"every step passes", 0, nil, 0, "", nil, []string{"first", "second", "third"}},
		{"the second step fails and the third does not run", 2, func(context.Context) error { return boom }, 0,
			"self-test, step 2 of 3 (second): boom", boom, []string{"first", "second"}},
		{"a step that panics is named, with the panic value", 2, func(context.Context) error { panic("oops") }, 0,
			"self-test, step 2 of 3 (second): panic: oops", nil, []string{"first", "second"}},
		{"a step that stops its goroutine is named", 2, func(context.Context) error { runtime.Goexit(); return nil }, 0,
			"self-test, step 2 of 3 (second): the step stopped its goroutine without returning, as t.FailNow does", nil, []string{"first", "second"}},
		{"a step that ignores its ctx and hangs is named when the deadline passes", 2, func(context.Context) error { <-release; return nil }, 50 * time.Millisecond,
			"self-test, step 2 of 3 (second): did not end: context deadline exceeded", context.DeadlineExceeded, []string{"first", "second"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex // a step that is abandoned may still be running when the test reads ran
			var ran []string
			step := func(i int, name string) Step {
				return Step{name, func(ctx context.Context) error {
					mu.Lock()
					ran = append(ran, name)
					mu.Unlock()
					if i == c.failAt {
						return c.act(ctx)
					}
					return nil
				}}
			}
			ctx := t.Context()
			if c.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, c.deadline)
				defer cancel()
			}
			err := Journey{Name: "self-test", Steps: []Step{step(1, "first"), step(2, "second"), step(3, "third")}}.Run(ctx)
			switch {
			case c.wantErr == "" && err != nil, c.wantErr != "" && (err == nil || err.Error() != c.wantErr):
				t.Errorf("Run returned %v, want %q", err, c.wantErr)
			case c.wantIs != nil && !errors.Is(err, c.wantIs):
				t.Errorf("Run returned %v, which does not wrap %v", err, c.wantIs)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(ran, c.wantRan) {
				t.Errorf("steps ran %v, want %v", ran, c.wantRan)
			}
		})
	}
}

func TestRunnerRefusesATableThatCannotRun(t *testing.T) {
	ok := func(context.Context) error { return nil }
	for _, c := range []struct {
		name string
		j    Journey
	}{
		{"no name", Journey{Name: "", Steps: []Step{{"a", ok}}}},
		{"no step", Journey{Name: "j"}},
		{"a step with no name", Journey{Name: "j", Steps: []Step{{"a", ok}, {"", ok}}}},
		{"a step with no function", Journey{Name: "j", Steps: []Step{{"a", nil}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.j.Run(t.Context()); err == nil {
				t.Error("Run succeeded")
			}
		})
	}
}

func TestRunnerAsksOnFailOnceForAFailureOnly(t *testing.T) {
	for _, c := range []struct {
		name      string
		fails     bool
		text      string
		wantCalls int
		wantErr   string
	}{
		{"a failing step is followed by the text", true, "the state", 1, "j, step 2 of 2 (b): boom\nthe state"},
		{"a passing journey does not ask", false, "the state", 0, ""},
		{"empty text adds no line", true, "", 1, "j, step 2 of 2 (b): boom"},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			second := func(context.Context) error { return nil }
			if c.fails {
				second = func(context.Context) error { return errors.New("boom") }
			}
			err := Journey{
				Name:   "j",
				Steps:  []Step{{"a", func(context.Context) error { return nil }}, {"b", second}},
				OnFail: func() string { calls++; return c.text },
			}.Run(t.Context())
			switch {
			case c.wantErr == "" && err != nil, c.wantErr != "" && (err == nil || err.Error() != c.wantErr):
				t.Errorf("Run returned %v, want %q", err, c.wantErr)
			case calls != c.wantCalls:
				t.Errorf("OnFail ran %d times, want %d", calls, c.wantCalls)
			}
		})
	}
}
