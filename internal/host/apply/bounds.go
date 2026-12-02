package apply

import (
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/verify"
)

const (
	// RunBudget is how old a run may be before it starts no further readmission batch and no further grants document. It
	// is the lowest of the run's bounds: the host's hard bound, the unit's start timeout and sync's mark for a dead run
	// all sit above it.
	RunBudget = 5 * time.Minute
	// ScanBound bounds 1 root-reach scan, getent, id, sudo and getfacl together, and the applied report's read of the user
	// database. A read that takes longer is stuck, and every render and revert of a run waits on it under the state lock.
	ScanBound = 60 * time.Second
	// readmitDeferBound is how long a readmission that the budget cuts may hold later grants documents off; past it a
	// document goes on, as it does over one that fails. Otherwise a flood of candidates would hold a document off for as
	// many runs as the flood has batches.
	readmitDeferBound = time.Hour
	// enforceBound bounds the loop that judges the host's sshd connections. A loop that takes longer is stuck on a journal
	// that does not answer, and the connections judged so far are ended rather than held.
	enforceBound = 2 * time.Minute
)

// ErrRunBudget is why the run starts no further readmission batch or grants document: it is [RunBudget] old, the change
// that waits is due for its revert, or a readmission walk ends waiting for a quarantine. It is no failure: a document that
// it holds off is Deferred, and the next run goes on.
var ErrRunBudget = errors.New("apply: the run's budget is spent")

// runBudget is what 1 Run has spent of [RunBudget]. A run's first batch always goes ahead, so that every run makes
// progress, and its first document is not held off by the budget itself.
type runBudget struct {
	start              time.Time
	batches, documents int
	deferred           int
	why                error
}

// budgetSpent is whether the run is RunBudget old. Its age is read from the pipeline's Clock at both ends, so that a
// clock that steps mid-run moves neither.
func (p *Pipeline) budgetSpent() bool { return p.cfg.Clock().Sub(p.budget.start) >= RunBudget }

func (p *Pipeline) deferUnderBudget(why error) Outcome {
	p.budget.deferred, p.budget.why = p.budget.deferred+1, why
	return Outcome{Verdict: verify.Verdict{Outcome: verify.Deferred, Reason: why}}
}

func (p *Pipeline) budgetLine() {
	if p.budget.deferred > 0 {
		p.danger(fmt.Sprintf("grants documents of the inbox wait for the next run, which goes on from there, and revocation records land (%d in this run): %v",
			p.budget.deferred, p.budget.why))
	}
}
