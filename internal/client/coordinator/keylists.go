package coordinator

import (
	"context"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ListKeyLists returns the key lists that the service s holds for tenant, the newest that each admin key of the stored head
// signed. The entries are the service's word: nothing in them is trusted until the signature has verified and the list has
// been held to its policy ([policydoc.VerifyKeyList]).
func ListKeyLists(ctx context.Context, s *svc.Service, tenant string, sign Signer) ([]*commonv1.Entry, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListKeyLists, &ownerv1.ListKeyListsRequest{})
	if err != nil {
		return nil, err
	}
	return resp.GetKeylists(), nil
}
