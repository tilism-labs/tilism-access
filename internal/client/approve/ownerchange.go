package approve

import (
	"context"
	"fmt"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ApproveOwnerChange is `tilism approve o-… --json`: it builds the edit of policy.yaml from the verified head and the
// change's fields alone ([ownerchange.Build]) and publishes it behind the publish approval. A service that answers with
// another change is [ownerchange.StopNotFound], and an error is a stop of [ownerchange.Build] or a failure.
func (a Approver) ApproveOwnerChange(ctx context.Context, id string) (publish.AppResult, error) {
	return publish.Publisher{Admin: a.Admin, Verifier: a.Verifier, Life: publish.DefaultLife}.PublishAppEdit(ctx, id, a.ownerChangeBuild(id))
}

func (a Approver) ownerChangeBuild(id string) publish.AppEdit {
	return func(ctx context.Context, service *svc.Service, read coordinator.Signer, tenant string, head policydoc.Doc) (ownerchange.Edit, error) {
		listed, ok, err := coordinator.GetOwnerChange(ctx, service, tenant, read, id)
		switch {
		case err != nil:
			return ownerchange.Edit{}, fmt.Errorf("the owner change could not be read: %w", err)
		case !ok || listed.GetId() != id:
			return ownerchange.Edit{}, ownerchange.StopNotFound
		}
		c, err := ownerchange.Parse(listed)
		if err != nil {
			return ownerchange.Edit{}, err
		}
		return ownerchange.Build(head, c, a.Admin.Now())
	}
}

// DenyOwnerChange is `tilism deny o-… --json`: like [Approver.Deny], it takes a call token of the read key and no touch. It
// is nil when the service holds the denial or already lists the change as denied. An expired change is
// [ownerchange.StopExpired], and an unknown one or one in another state is [ownerchange.StopNotFound].
func (a Approver) DenyOwnerChange(ctx context.Context, id string) error {
	return a.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		sess, err := a.open(ctx, paths, s)
		if err != nil {
			return err
		}
		resp, err := coordinator.DenyRequest(ctx, sess.service, s.Tenant, sess.call, &ownerv1.DenyRequestRequest{Id: id})
		switch {
		case connect.CodeOf(err) == connect.CodeNotFound:
			return ownerchange.StopNotFound
		case err != nil:
			return fmt.Errorf("the denial could not be sent, so the owner change may still wait: %w", err)
		case held(resp.GetVerdict()):
			return nil
		case resp.GetRefusal() == ownerv1.Refusal_REFUSAL_WINDOW:
			return ownerchange.StopExpired
		case resp.GetRefusal() != ownerv1.Refusal_REFUSAL_STALE:
			return fmt.Errorf("the owner change was not denied: the coordination service refused with %s", resp.GetRefusal())
		}
		listed, ok, err := coordinator.GetOwnerChange(ctx, sess.service, s.Tenant, sess.read, id)
		switch {
		case err != nil:
			return fmt.Errorf("the owner change was not denied, and what became of it could not be read: %w", err)
		case !ok || listed.GetId() != id:
			return ownerchange.StopNotFound
		case listed.GetState() == ownerv1.RequestState_REQUEST_STATE_DENIED:
			return nil
		case listed.GetState() == ownerv1.RequestState_REQUEST_STATE_EXPIRED:
			return ownerchange.StopExpired
		}
		return ownerchange.StopNotFound
	})
}
