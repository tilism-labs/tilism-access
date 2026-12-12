//go:build unix

package cmd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/packaging"
)

func TestARunThatOutlivesItsHardBoundExitsAndOneThatEndsFirstNeverDoes(t *testing.T) {
	for _, row := range []struct {
		name     string
		bound    time.Duration
		hold     bool
		wantExit bool
	}{
		{"a run that outlives the bound", 50 * time.Millisecond, true, true},
		{"a run that ends before the bound", time.Second, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			exited := make(chan int, 1)
			r.exit, r.hardBound = func(code int) { exited <- code }, row.bound
			r.pipe = &fakePipeline{r: r}
			if row.hold {
				r.pipe.hold = make(chan struct{})
			}
			done := make(chan int)
			go func() { done <- r.run("", "run") }()
			var code int
			var exitedAtBound bool
			select {
			case code = <-exited:
				exitedAtBound = true
			case <-done:
				select {
				case code = <-exited:
					exitedAtBound = true
				case <-time.After(row.bound + 100*time.Millisecond): // past the bound, which started before the run did
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the run neither ended nor exited itself")
			}
			if exitedAtBound != row.wantExit || (row.wantExit && code != exitHardBound) {
				t.Errorf("exited at the bound %v with code %d; want %v with code %d", exitedAtBound, code, row.wantExit, exitHardBound)
			}
			if row.hold {
				if got := r.errOut.String(); strings.Count(got, "hard bound") != 1 {
					t.Errorf("standard error is %q; want 1 line about the hard bound", got)
				}
				close(r.pipe.hold)
				<-done
			}
		})
	}
}

func TestTheApplyUnitsStartTimeoutIsTheRunTimeout(t *testing.T) {
	directives, err := packaging.ReadUnit("tlmaccess-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := packaging.Value(directives, "Service", "TimeoutStartSec")
	if want := fmt.Sprintf("%dmin", RunTimeout/time.Minute); got != want || RunTimeout%time.Minute != 0 {
		t.Errorf("the apply unit has TimeoutStartSec=%q; want %q, which is RunTimeout %v", got, want, RunTimeout)
	}
}

func TestAVerbWithoutAnExitIsRefusedBeforeItOpensTheState(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	r.noExit, r.pipe = true, &fakePipeline{r: r}
	if code := r.run("", "run"); code != exitFail || !strings.Contains(r.errOut.String(), "no Exit") || r.pipe.inside != "" {
		t.Errorf("run exited %d with %q; want exit 1, the missing Exit named, and no pipeline run", code, r.errOut.String())
	}
}

func TestTheRunBoundsNestFromTheBudgetToTheStaleMark(t *testing.T) {
	if apply.RunBudget >= hardBound || hardBound >= RunTimeout || RunTimeout > spool.RunStale {
		t.Errorf("budget %v, hard bound %v, start timeout %v, stale mark %v; want each below the next, the last 2 possibly equal",
			apply.RunBudget, hardBound, RunTimeout, spool.RunStale)
	}
}
