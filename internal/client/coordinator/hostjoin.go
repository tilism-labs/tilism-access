package coordinator

import (
	"context"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Every value that these calls return is the service's word: message 1 until Ta verifies, and a state always.

// ClaimHostJoin claims the waiting record of handle for tenant and returns the claim with message 1 when it is
// HOST_JOIN_CLAIM_CLAIMED. It sends the handle and nothing computed from the code's secret.
func ClaimHostJoin(ctx context.Context, s *svc.Service, tenant string, sign Signer, handle string) (*ownerv1.ClaimHostJoinResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.ClaimHostJoin, &ownerv1.ClaimHostJoinRequest{Handle: handle})
}

// AnswerHostJoin stores req, message 2, and returns the record's state after the call. A retry sends the bytes of the first
// call again, which the service answers as a duplicate.
func AnswerHostJoin(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.AnswerHostJoinRequest) (ownerv1.HostJoinState, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.AnswerHostJoin, req)
	if err != nil {
		return ownerv1.HostJoinState_HOST_JOIN_STATE_UNSPECIFIED, err
	}
	return resp.GetState(), nil
}

// WaitHostJoin is the long poll for message 3 of the record that sid names. stateWas is the state that the caller read
// last, and nil for none.
func WaitHostJoin(ctx context.Context, s *svc.Service, tenant string, sign Signer, sid []byte, stateWas *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.WaitHostJoin, &ownerv1.WaitHostJoinRequest{Sid: sid, StateWas: stateWas})
}

func CancelHostJoin(ctx context.Context, s *svc.Service, tenant string, sign Signer, sid []byte) (ownerv1.HostJoinState, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.CancelHostJoin, &ownerv1.CancelHostJoinRequest{Sid: sid})
	if err != nil {
		return ownerv1.HostJoinState_HOST_JOIN_STATE_UNSPECIFIED, err
	}
	return resp.GetState(), nil
}
