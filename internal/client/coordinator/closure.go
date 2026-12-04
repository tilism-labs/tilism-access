package coordinator

import (
	"context"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// PostClosure sends closure, an account closure document, to the service s as the owner of tenant, under a call token from
// sign, which must be an admin key's. `deleted` is true exactly when the tenant is gone, and a caller that got no answer
// sends the same entry again.
func PostClosure(ctx context.Context, s *svc.Service, tenant string, sign Signer, closure *commonv1.Entry) (*ownerv1.PostClosureResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.PostClosure, &ownerv1.PostClosureRequest{Closure: closure})
}

// GetClosure returns the tenant's live candidate closure at the service s, and nil when the tenant holds none. The
// candidate is the service's word, so the caller checks it and its signatures under its own verified head before it signs
// anything over it.
func GetClosure(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*commonv1.Entry, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetClosure, &ownerv1.GetClosureRequest{})
	if err != nil {
		return nil, err
	}
	return resp.GetClosure(), nil
}
