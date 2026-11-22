package approver

import (
	"context"
	"errors"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Check is one of the owner's local checks on a request that the delegation's scope already allows. A nil error means no
// objection, and any error refuses the request. A check has no side effect beyond what it records for the owner.
type Check interface {
	Check(ctx context.Context, q Query) error
}

// Query is what the verified request and the verified policy say, and the clock that the decision is made at. It holds no
// reason and no token: only the [CIToken], which is no Check, needs the token, and no check reads the agent's words.
type Query struct {
	ID, Agent, Host, Account, Command string
	TTL                               time.Duration
	Doc                               policydoc.Doc
	Now                               time.Time
}

// errCheckPanicked is what a check that panicked is read as. The panic value is dropped, because it may hold the request.
var errCheckPanicked = errors.New("approver: a check panicked")

// runChecks runs every check in order and stops at the first that refuses. A panic is a refusal, so that 1 check cannot take the approver down or approve by not
// returning.
func runChecks(ctx context.Context, checks []Check, q Query) error {
	for _, c := range checks {
		if err := runCheck(ctx, c, q); err != nil {
			return err
		}
	}
	return nil
}

func runCheck(ctx context.Context, c Check, q Query) (err error) {
	defer func() {
		if recover() != nil {
			err = errCheckPanicked
		}
	}()
	return c.Check(ctx, q)
}
