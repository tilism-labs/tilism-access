package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// changeImportHandler keeps the change in FILE once every signature of it verifies under the head that this device follows, and
// sends and signs nothing.
func changeImportHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("change import takes 1 file, the change that another device exported. Run tilism help change import for its form")}
	}
	return publish.Publisher{Admin: c.adminFor()}.ImportChange(ctx, c.Args[0])
}

// changeCancelHandler drops the change that this device keeps, and needs no network and no key.
func changeCancelHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("change cancel takes 1 change ID, c- and 32 hex digits. Run tilism help change cancel for its form")}
	}
	id, err := changes.ParseID(c.Args[0])
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	return publish.Publisher{Admin: c.adminFor()}.CancelChange(ctx, id)
}
