package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// stateRemoveRetiredHandler refuses a DIR that breaks its path rule with exit 2 before anything is read. A held lock is exit 75,
// and every other refusal is exit 1 with nothing deleted ([publish.Publisher.RemoveRetired]).
func stateRemoveRetiredHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("state remove-retired takes the path of 1 retired state directory, as status --json prints it. Run tilism help state remove-retired for its form")}
	}
	err := publish.Publisher{Admin: c.adminFor()}.RemoveRetired(ctx, c.Args[0])
	if usage := (*publish.UsageError)(nil); errors.As(err, &usage) {
		return &ExitError{ExitUsage, err}
	}
	return err
}
