package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// agentAddHandler is `tilism agent add NAME`. [publish.Publisher.AddAgent] decides everything and prints the token, and this
// gives each kind of outcome its exit code.
func agentAddHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("agent add takes 1 agent name. Run tilism help agent add for its form")}
	}
	return agentAddExit(publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.AddAgent(ctx, c.Args[0]))
}

// agentAddExit gives the outcomes of AddAgent their codes. A name that is no agent's and a run with no terminal are exit 2,
// and a look, a kept change and a key left from a cancelled invite are exit 3, because the invite is made. A busy lock and a
// locked read key before the invite stay 75 and 77, and any other refusal is exit 1.
func agentAddExit(err error) error {
	var usage *publish.UsageError
	var look *publish.LookError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &usage), errors.Is(err, publish.ErrNeedsTerminal):
		return &ExitError{ExitUsage, err}
	case errors.As(err, &look), errors.Is(err, publish.ErrApprovedCancelled), errors.Is(err, publish.ErrChangeWaits), errors.Is(err, publish.ErrPairWaits):
		return &ExitError{ExitLook, err}
	}
	return err
}
