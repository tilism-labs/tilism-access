package coordinator

import (
	"context"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// CreateInvite sends req, an agent invite that an admin key signed or a device invite that a read key signed, to the service s
// as the owner of tenant; the invite counts and not the token, so sign may be the read key's. A caller that sends the same
// bytes again after a transport error gets DUPLICATE with the invite's state.
func CreateInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.CreateInvite, req)
}

// OwnerGetInvite returns the invite id of tenant at the OwnerService of s, with the join of the agent that used it; it is not
// [GetInvite], which is the agent's. The caller verifies the invite and the join under its own head before it trusts either.
func OwnerGetInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (*ownerv1.StoredInvite, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetInvite, &ownerv1.OwnerServiceGetInviteRequest{InviteId: id})
	if err != nil {
		return nil, err
	}
	return resp.GetInvite(), nil
}

// ListInvites returns the page of the tenant's invite rows that follows the cursor after, newest first and at most
// [ownerv1.MaxPage]. The rows are advisory: a device uses them to choose and to count and never to decide what an invite says.
func ListInvites(ctx context.Context, s *svc.Service, tenant string, sign Signer, after *string) (*ownerv1.ListInvitesResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListInvites, &ownerv1.ListInvitesRequest{After: after, Limit: ownerv1.MaxPage})
}

// WaitInvite is [OwnerGetInvite] as a long poll: the service answers at once when the invite's state differs from stateWas or
// stateWas is nil, and otherwise holds the call for up to 25 seconds. A caller that keeps asking is paced by the service and
// not by a sleep.
func WaitInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, stateWas *ownerv1.InviteState) (*ownerv1.StoredInvite, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.WaitInvite, &ownerv1.WaitInviteRequest{InviteId: id, StateWas: stateWas})
	if err != nil {
		return nil, err
	}
	return resp.GetInvite(), nil
}

// CancelInvite ends the open or joined invite id of tenant for reason, and the read key may sign it because a cancel carries no
// document and only moves an invite toward no. It returns the service's word on the state: CANCELLED when the cancel took or
// was done already, APPROVED when the head holds the invite's key, and EXPIRED when the invite had ended first.
func CancelInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.CancelInvite, &ownerv1.CancelInviteRequest{InviteId: id, Reason: reason})
	if err != nil {
		return ownerv1.InviteState_INVITE_STATE_UNSPECIFIED, err
	}
	return resp.GetState(), nil
}

// RevealInvite sends nonce, this device's reveal nonce E for the joined invite id, with device, its own name, and the read key
// may sign it because the pairing code still has to match on this device. A call that got no answer is sent again once with
// the same request, and REFUSED with REFUSAL_STALE is an invite no longer joined. No error that this device makes holds the
// nonce, and the caller clears it.
func RevealInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, id, device string, nonce []byte) (*ownerv1.RevealInviteResponse, error) {
	req := &ownerv1.RevealInviteRequest{InviteId: id, Device: device, Reveal: nonce}
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.RevealInvite, req)
	if ctx.Err() == nil && NoReply(err) {
		resp, err = call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.RevealInvite, req)
	}
	return resp, err
}
