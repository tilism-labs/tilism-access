package coordinator

import (
	"context"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ListJoinRequests returns the tenant's live join requests, newest first and at most 16 in 1 page. Every field but each
// request's signed bytes is the service's word, so the caller verifies each request (agentdoc.VerifyJoinRequest) before it
// trusts any field of it.
func ListJoinRequests(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*ownerv1.ListJoinRequestsResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListJoinRequests, &ownerv1.ListJoinRequestsRequest{})
}
