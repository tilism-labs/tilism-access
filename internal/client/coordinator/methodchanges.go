package coordinator

import (
	"context"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// StartMethodAdd starts the run of an add of a sign-in method as the owner of tenant, under a call token from sign, which
// may be the read key's. The run's ID that it answers is a bearer of the run, so no caller prints it.
func StartMethodAdd(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.StartMethodAddRequest) (*ownerv1.StartMethodAddResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.StartMethodAdd, req)
}

// FinishMethodAdd redeems the code that ended a run under its verifier and returns the method that the service verified
// in the run, which is its word. It spends the code, so a caller never sends it twice: a second completion of a run is
// refused whatever the first's answer was.
func FinishMethodAdd(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.FinishMethodAddRequest) (*ownerv1.MethodRecord, error) {
	resp, err := call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.FinishMethodAdd, req)
	if err != nil {
		return nil, err
	}
	return resp.GetRecord(), nil
}

// ApplyMethodChange sends change, a method change document and its 1 signature in [readauth.SignInMethodNamespace]. The
// document is what counts and not the token, so sign may be the read key's.
func ApplyMethodChange(ctx context.Context, s *svc.Service, tenant string, sign Signer, change *commonv1.Signed) (*ownerv1.ApplyMethodChangeResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.ApplyMethodChange,
		&ownerv1.ApplyMethodChangeRequest{Change: change})
}

// ListMethodChanges returns the applied method changes of tenant, newest first and at most 100. Each is a signed document
// that the caller verifies before it trusts it, and its applied_at is the service's word.
func ListMethodChanges(ctx context.Context, s *svc.Service, tenant string, sign Signer) ([]*ownerv1.AppliedMethodChange, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListMethodChanges, &ownerv1.ListMethodChangesRequest{})
	if err != nil {
		return nil, err
	}
	return resp.GetChanges(), nil
}

// ListSignInMethods returns every sign-in method of tenant, whether the provider methods are on and the tenant's
// creation time. All of it is the service's word.
func ListSignInMethods(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*ownerv1.ListSignInMethodsResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListSignInMethods, &ownerv1.ListSignInMethodsRequest{})
}
