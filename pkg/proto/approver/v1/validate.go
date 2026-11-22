package approverv1

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (x *ListPendingRequest) Validate() error { return ownerv1.CheckPage(x.After, x.GetLimit()) }

func (x *ListPendingResponse) Validate() error {
	return ownerv1.CheckRequestPage(x.GetRequests(), x.Next)
}

func (x *ApproveRequest) Validate() error {
	return (&ownerv1.ApproveRequestRequest{Id: x.GetId(), Cert: x.GetCert()}).Validate()
}

func (x *ApproveResponse) Validate() error {
	return ownerv1.CheckVerdict(x.GetVerdict(), x.Refusal)
}

func (x *ApproverServiceGetPolicyRequest) Validate() error {
	return (&agentv1.AgentServiceGetPolicyRequest{Version: x.Version, IfNot: x.IfNot}).Validate()
}

func (x *ApproverServiceGetPolicyResponse) Validate() error {
	return (&agentv1.AgentServiceGetPolicyResponse{Policy: x.Policy}).Validate()
}

func (x *ApproverServiceGetGrantsRequest) Validate() error {
	return (&ownerv1.GetGrantsRequest{Server: x.GetServer(), Hash: x.Hash, IfNot: x.IfNot}).Validate()
}

func (x *ApproverServiceGetGrantsResponse) Validate() error {
	return (&ownerv1.GetGrantsResponse{Grants: x.Grants}).Validate()
}

func (x *ApproverServicePostRecordsRequest) Validate() error {
	return (&ownerv1.OwnerServicePostRecordsRequest{Entries: x.GetEntries()}).Validate()
}

func (x *ApproverServicePostRecordsResponse) Validate() error {
	return (&ownerv1.OwnerServicePostRecordsResponse{Results: x.GetResults()}).Validate()
}

func (x *ListPendingGrantsRequest) Validate() error { return ownerv1.CheckPage(x.After, x.GetLimit()) }

func (x *ListPendingGrantsResponse) Validate() error {
	if n := len(x.GetGrants()); n > ownerv1.MaxPage {
		return fmt.Errorf("%d grants, over the %d limit", n, ownerv1.MaxPage)
	}
	for i, g := range x.GetGrants() {
		if !names.ValidHost(g.GetServer()) {
			return fmt.Errorf("grants %d: server is not a host name", i)
		}
		if !names.ValidPreviousHash(g.GetHash()) {
			return fmt.Errorf("grants %d: hash is not sha256: and 64 lowercase hex characters", i)
		}
	}
	return ownerv1.CheckCursor("next", x.Next)
}

func (x *CosignRequest) Validate() error {
	return (&ownerv1.PublishGrantsRequest{Grants: x.GetGrants()}).Validate()
}

func (x *CosignResponse) Validate() error {
	return (&ownerv1.PublishGrantsResponse{Verdict: x.GetVerdict(), Refusal: x.Refusal, Hash: x.Hash}).Validate()
}
