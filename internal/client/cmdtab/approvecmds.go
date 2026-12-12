package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/client/approve"
)

// approveHandler is `tlmaccess approve`: a request's ID (r-…), and with --json an owner change's (o-…). A change's (c-…)
// is a usage error.
func approveHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("approve takes 1 ID, r- or o- and 32 hex digits. Run tlmaccess help approve for its form")}
	}
	if isOwnerChangeID(c.Args[0]) {
		return approveOwnerChangeHandler(ctx, c)
	}
	if c.Has("json") {
		return &ExitError{ExitUsage, errors.New("approve takes --json only with an owner change's ID, o- and 32 hex digits")}
	}
	id, err := approve.ParseID(c.Args[0])
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	return approveExit(approve.Approver{Admin: c.adminFor(), Yes: c.Has("yes")}.Approve(ctx, id))
}

// approveExit makes an approval that the owner declined in the signing helper exit 5, "denied", so that it is told from a
// signer that failed, which is exit 1 and leaves the request pending.
func approveExit(err error) error {
	if errors.Is(err, approve.ErrDeniedInHelper) {
		return &ExitError{ExitDenied, err}
	}
	return err
}

// pendingHandler is `tlmaccess pending`, whose --request ID and --no-follow come together and only with --json. Every other use
// of them is a usage error, before the lock is taken.
func pendingHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("pending takes no arguments. Run tlmaccess help pending for its form")}
	}
	asked, noFollow := c.Values("request"), c.Has("no-follow")
	if len(asked) == 0 && !noFollow {
		return approve.Approver{Admin: c.adminFor(), JSON: c.Has("json")}.Pending(ctx)
	}
	if len(asked) == 0 || !noFollow || !c.Has("json") {
		return &ExitError{ExitUsage, errors.New("pending takes --request ID and --no-follow together, with --json, and each only with the others. Run tlmaccess help pending for its form")}
	}
	id, err := approve.ParseID(asked[0])
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	return approve.Approver{Admin: c.adminFor(), JSON: true}.PendingNoFollow(ctx, id)
}

// denyHandler is `tlmaccess deny`: a request's ID (r-…), and with --json an owner change's (o-…). A change's ID (c-…) is
// `tlmaccess change cancel`, which takes no note.
func denyHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("deny takes 1 ID, r- or o- and 32 hex digits. Run tlmaccess help deny for its form")}
	}
	if isOwnerChangeID(c.Args[0]) {
		return denyOwnerChangeHandler(ctx, c)
	}
	if c.Has("json") {
		return &ExitError{ExitUsage, errors.New("deny takes --json only with an owner change's ID, o- and 32 hex digits")}
	}
	id, err := approve.ParseID(c.Args[0])
	switch {
	case errors.Is(err, approve.ErrChangeID) && len(c.Values("note")) > 0:
		return &ExitError{ExitUsage, errors.New("denying a change (c-…) is tlmaccess change cancel, which takes no note")}
	case errors.Is(err, approve.ErrChangeID):
		return c.handOff(ctx, "change cancel")
	case err != nil:
		return &ExitError{ExitUsage, err}
	}
	var note *string
	if notes := c.Values("note"); len(notes) == 1 {
		note = &notes[0]
	}
	return approve.Approver{Admin: c.adminFor()}.Deny(ctx, id, note)
}
