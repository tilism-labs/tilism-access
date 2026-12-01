package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// restoreDismissHandler checks ID and NAME before it takes any lock, so a form that breaks its rule is exit 2, and then records
// the dismissal on this device. It needs no network, no key and no head check.
func restoreDismissHandler(ctx context.Context, c *Call) error {
	if len(c.Args) < 1 || len(c.Args) > 2 {
		return &ExitError{ExitUsage, errors.New("restore dismiss takes the ID of an item of status's restore and, for an item that has a name, its NAME. Run tilism help restore dismiss for its form")}
	}
	id, name := c.Args[0], ""
	if len(c.Args) == 2 {
		name = c.Args[1]
	}
	if err := keys.CheckRestoreItem(id, name); err != nil {
		return &ExitError{ExitUsage, err}
	}
	return publish.Publisher{Admin: c.adminFor()}.DismissRestore(ctx, id, name)
}
