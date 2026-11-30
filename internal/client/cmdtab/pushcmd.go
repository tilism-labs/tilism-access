package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/push"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// hostPushHandler gives each kind of refusal of [push.Pusher] its exit code. A server name that no server has is exit 2,
// and a run that has a server to look at (skipped, not reached, refused something, or sent anything its signed report does
// not show applied) is exit 3 with the lines already printed. A busy lock is left to [exitCode], which gives it 75.
func hostPushHandler(ctx context.Context, c *Call) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("host push: the tilism program that ssh runs as ensure: %w", err)
	}
	admin := c.adminFor()
	return hostPushExit(push.Pusher{
		Admin: admin,
		Head: func(ctx context.Context, paths localstate.Paths) (policydoc.Doc, error) {
			head, err := publish.Publisher{Admin: admin}.StoredHead(ctx, paths)
			if err != nil {
				return policydoc.Doc{}, err
			}
			return head.Doc(), nil
		},
		Verifier: publish.Publisher{Admin: admin}.OpenVerifier,
		Withheld: publish.Publisher{Admin: admin}.Withheld,
		Exe:      exe,
		Environ:  os.Environ(),
	}.Push(ctx, c.Args))
}

// hostPushExit gives the refusals of Push their codes and leaves every other error as it is. A run that needs a look has
// printed its lines already, so its exit has no text.
func hostPushExit(err error) error {
	switch {
	case errors.Is(err, push.ErrUsage):
		return &ExitError{ExitUsage, err}
	case errors.Is(err, push.ErrNeedsLook):
		return &ExitError{ExitLook, nil}
	}
	return err
}
