package coordinator

import (
	"context"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// BlockJoinRequestIdentity blocks the sign-in identity that the join request id of tenant names, which a read key may sign
// because a block only moves toward no. The service ends the request and every session and join code of the identity, and
// returns the block it already holds for an identity blocked before.
func BlockJoinRequestIdentity(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (*ownerv1.JoinBlock, error) {
	return blockJoinIdentity(ctx, s, tenant, sign, &ownerv1.BlockJoinIdentityRequest{From: &ownerv1.BlockJoinIdentityRequest_RequestId{RequestId: id}})
}

// BlockJoinMethodIdentity is [BlockJoinRequestIdentity] for the sign-in method methodID, so that an identity whose
// request has aged out, or that made none, can be blocked.
func BlockJoinMethodIdentity(ctx context.Context, s *svc.Service, tenant string, sign Signer, methodID string) (*ownerv1.JoinBlock, error) {
	return blockJoinIdentity(ctx, s, tenant, sign, &ownerv1.BlockJoinIdentityRequest{From: &ownerv1.BlockJoinIdentityRequest_MethodId{MethodId: methodID}})
}

func blockJoinIdentity(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.BlockJoinIdentityRequest) (*ownerv1.JoinBlock, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.BlockJoinIdentity, req)
	if err != nil {
		return nil, err
	}
	return resp.GetBlock(), nil
}

// ListJoinBlocks returns the tenant's blocks, newest first and at most 64. Every field of a block but its ID is the service's
// word.
func ListJoinBlocks(ctx context.Context, s *svc.Service, tenant string, sign Signer) ([]*ownerv1.JoinBlock, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListJoinBlocks, &ownerv1.ListJoinBlocksRequest{})
	if err != nil {
		return nil, err
	}
	return resp.GetBlocks(), nil
}

// LiftJoinBlock deletes the block blockID of tenant, so that its identity can sign in again. The service takes only the token
// of an admin key of the stored head, because a lift moves toward yes, and answers a read key's token with `unauthenticated`.
func LiftJoinBlock(ctx context.Context, s *svc.Service, tenant string, sign Signer, blockID string) error {
	_, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.LiftJoinBlock, &ownerv1.LiftJoinBlockRequest{BlockId: blockID})
	return err
}
