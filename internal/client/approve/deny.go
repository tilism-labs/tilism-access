package approve

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// Deny is `tilism deny r-…`: the owner's no to request id, with the note that the agent is shown when note is not nil. A
// denial is no signed document and can only move the request toward no, so it takes a call token of the read key, no touch
// and no verified head. The note is checked by [ownerv1.DenyRequestRequest.Validate] before the owner state is opened or any
// call is made.
func (a Approver) Deny(ctx context.Context, id string, note *string) error {
	req := &ownerv1.DenyRequestRequest{Id: id, Note: note}
	if err := req.Validate(); err != nil {
		return fmt.Errorf("nothing was denied: %w", err)
	}
	return a.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		sess, err := a.open(ctx, paths, s)
		if err != nil {
			return err
		}
		if err := sendDenial(ctx, sess, s.Tenant, req); err != nil {
			return err
		}
		say(a.Admin.Out, "Denied request %s%s.\n", idPrefix, id)
		return nil
	})
}

// sendDenial sends req under the session's call token and is nil only when the service holds the denial. It is the 1 sender
// of a denial, and prints nothing.
func sendDenial(ctx context.Context, sess session, tenant string, req *ownerv1.DenyRequestRequest) error {
	id := req.GetId()
	resp, err := coordinator.DenyRequest(ctx, sess.service, tenant, sess.call, req)
	if err != nil {
		return fmt.Errorf("the denial could not be sent, so request %s%s may still be pending: %w", idPrefix, id, err)
	}
	if held(resp.GetVerdict()) {
		return nil
	}
	if text, ok := lostTo(resp.GetRefusal()); ok {
		return fmt.Errorf("request %s%s was not denied: %s", idPrefix, id, text)
	}
	return fmt.Errorf("request %s%s was not denied: the coordination service refused with %s", idPrefix, id, resp.GetRefusal())
}
