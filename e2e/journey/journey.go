// Package journey runs an end-to-end journey: a named, ordered table of steps that plays 1 person's use of the built tlmaccess
// against a real coordinator and real sshd containers, and that names the step that failed.
package journey

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// stepTimeout bounds 1 step. A step that waits for something sets a tighter bound on that wait itself.
const stepTimeout = 10 * time.Minute

// Step is 1 named action of a journey. Run returns an error that says what was asked and what came back, and is a
// closure over the journey's own state, so a later step reads what an earlier one made.
type Step struct {
	Name string
	Run  func(ctx context.Context) error
}

type Journey struct {
	Name  string
	Steps []Step
	// OnFail, when set, returns safe-to-show text about the world that a failed step leaves, once, on the first failure. A
	// step that outlasts its deadline keeps running, so whatever OnFail shares with the steps has to be safe for concurrent
	// use.
	OnFail func() string
}

// Run runs the steps in order and stops at the first that fails, with an error that reads "<journey>, step N of M (<name>):
// <error>". A journey with no name, no step, or a step with no name or no function is refused before any step runs.
func (j Journey) Run(ctx context.Context) error {
	if err := j.validate(); err != nil {
		return err
	}
	for i, s := range j.Steps {
		if err := runStep(ctx, s); err != nil {
			return fmt.Errorf("%s, step %d of %d (%s): %w%s", j.Name, i+1, len(j.Steps), s.Name, err, j.failState())
		}
	}
	return nil
}

func (j Journey) failState() string {
	if j.OnFail == nil {
		return ""
	}
	if text := j.OnFail(); text != "" {
		return "\n" + text
	}
	return ""
}

func (j Journey) Test(t testing.TB) {
	t.Helper()
	if err := j.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// runStep runs s in its own goroutine and waits for it or for ctx, so that a step that panics, calls t.FailNow or hangs
// is still an error that [Journey.Run] names. A step that outlasts ctx keeps its goroutine, because nothing can stop a
// goroutine that does not look at its ctx.
func runStep(ctx context.Context, s Step) error {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("not started: %w", err)
	}
	done := make(chan error, 1)
	go callStep(ctx, s, done)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		select {
		case err := <-done: // the step ended together with ctx, and its own result is the better one
			return err
		default:
			return fmt.Errorf("did not end: %w", ctx.Err())
		}
	}
}

// callStep sends what s.Run returns to done, and an error in place of a result when s.Run panics or stops its goroutine.
// The error holds the panic value and not the stack.
func callStep(ctx context.Context, s Step, done chan<- error) {
	var err error
	returned := false
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		} else if !returned {
			err = errors.New("the step stopped its goroutine without returning, as t.FailNow does")
		}
		done <- err
	}()
	err = s.Run(ctx)
	returned = true
}

func (j Journey) validate() error {
	if j.Name == "" || len(j.Steps) == 0 {
		return errors.New("journey: a journey needs a name and at least 1 step")
	}
	for i, s := range j.Steps {
		if s.Name == "" || s.Run == nil {
			return fmt.Errorf("journey %s: step %d of %d has no name or no function", j.Name, i+1, len(j.Steps))
		}
	}
	return nil
}
