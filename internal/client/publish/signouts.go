package publish

import (
	"context"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// SignOut is 1 ACTIVITY_KIND_SESSION_ENDED row of the activity log: its time, the ended session's public ID, and what its
// detail says.
type SignOut struct {
	At        time.Time
	SessionID string
	ownerchange.SessionEnd
}

// signOutsOf is the [Status.SignOuts] that s lists for tenant, newest first, and true when the service listed them. A failed
// call is false, and so is a page with a row whose subject is no session's public ID or whose detail is not in the grammar,
// as a reader refuses an unknown field.
func signOutsOf(ctx context.Context, s *svc.Service, tenant string, read coordinator.Signer) ([]SignOut, bool) {
	page, err := coordinator.ListActivity(ctx, s, tenant, read, ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_ENDED)
	if err != nil {
		return nil, false
	}
	out := []SignOut{}
	for _, e := range page.GetEvents() {
		if e.GetKind() != ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_ENDED {
			continue
		}
		end, ok := ownerchange.SessionEndOf(e.GetDetail())
		if !ok || !names.ValidHex16(e.GetSubject()) {
			return nil, false
		}
		out = append(out, SignOut{At: time.Unix(int64(e.GetAt()), 0).UTC(), SessionID: e.GetSubject(), SessionEnd: end}) //nolint:gosec // G115: the wire client holds at to 2^53-1
	}
	return out, true
}
