package coordinator

import (
	"context"
	"errors"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// HandleHeader is the request header of CreateJoinRequest that carries the sign-in handle of RedeemJoinCode, in place of a
// token.
const HandleHeader = "Tlmaccess-Handle"

// ListJoinRequests returns the tenant's live join requests, newest first and at most 16 in 1 page. Every field but each
// request's signed bytes is the service's word, so the caller verifies each request (agentdoc.VerifyJoinRequest) before it
// trusts any field of it.
func ListJoinRequests(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*ownerv1.ListJoinRequestsResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListJoinRequests, &ownerv1.ListJoinRequestsRequest{})
}

// RedeemJoinCode spends the join code of a sign-in under its PKCE verifier, with no token and no tenant, because the code names
// the tenant. Every field of the answer is the service's word.
func RedeemJoinCode(ctx context.Context, s *svc.Service, req *ownerv1.RedeemJoinCodeRequest) (*ownerv1.RedeemJoinCodeResponse, error) {
	return callTokenless(ctx, s, ownerv1connect.NewOwnerServiceClient, ownerv1connect.OwnerServiceClient.RedeemJoinCode, req)
}

var errHandle = errors.New("coordinator: the sign-in handle is not in the challenge grammar, so the join request was not sent")

// CreateJoinRequest sends a new device's join request under handle in [HandleHeader], with no token and no tenant, because a
// call that carries a handle and a token is refused. A handle outside the challenge grammar is refused before anything is
// sent.
func CreateJoinRequest(ctx context.Context, s *svc.Service, handle string, req *ownerv1.CreateJoinRequestRequest) (*ownerv1.CreateJoinRequestResponse, error) {
	if !readauth.ValidChallenge(handle) {
		return nil, errHandle
	}
	return callUnder(ctx, s, handle, ownerv1connect.NewOwnerServiceClient, ownerv1connect.OwnerServiceClient.CreateJoinRequest, req)
}

// GetJoinRequest returns the join request id of tenant with its answer, its reveal and its state, read under a read token
// from sign. Everything but the signed request is the service's word, and not_found is an error here.
func GetJoinRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (*ownerv1.StoredJoinRequest, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetJoinRequest, &ownerv1.GetJoinRequestRequest{RequestId: id})
	if err != nil {
		return nil, err
	}
	return resp.GetRequest(), nil
}

// AnswerJoinRequest sends answer, this device's 32-byte answer nonce E for the open join request id of tenant. An answer
// approves nothing by itself, because the code still has to match on this device, so the read key may sign it. The service
// stores the first answer only: the same bytes again are DUPLICATE, and other bytes or a request no longer open are REFUSED
// with REFUSAL_STALE.
func AnswerJoinRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, answer []byte) (*ownerv1.AnswerJoinRequestResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.AnswerJoinRequest, &ownerv1.AnswerJoinRequestRequest{RequestId: id, Answer: answer})
}

// CancelJoinRequest ends the live join request id of tenant and returns the state that the service reports, CANCELLED or,
// when the run had already ended, APPROVED or EXPIRED. A read key may sign the call because a cancel only moves a request
// toward no.
func CancelJoinRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, reason ownerv1.CancelReason) (ownerv1.JoinRequestState, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.CancelJoinRequest, &ownerv1.CancelJoinRequestRequest{RequestId: id, Reason: reason})
	if err != nil {
		return ownerv1.JoinRequestState_JOIN_REQUEST_STATE_UNSPECIFIED, err
	}
	return resp.GetState(), nil
}

func RevealJoinRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, reveal []byte) (*ownerv1.RevealJoinRequestResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.RevealJoinRequest, &ownerv1.RevealJoinRequestRequest{RequestId: id, Reveal: reveal})
}

func ProveJoinRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, proof []byte) (*ownerv1.ProveJoinRequestResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.ProveJoinRequest, &ownerv1.ProveJoinRequestRequest{RequestId: id, Proof: proof})
}
