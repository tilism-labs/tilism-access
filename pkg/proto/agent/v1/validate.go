package agentv1

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	// maxAskDoc is 4 KiB, above the format's own cap agentdoc.MaxAsk (1,024 bytes).
	maxAskDoc = 4 << 10
)

func (x *CreateRequestRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetRequest(), ownerv1.MaxRequestDoc)
}

func (x *CreateRequestResponse) Validate() error {
	return ownerv1.CheckCreated(x.GetVerdict(), x.Refusal, x.Id, x.State != nil, int32(x.GetState()), ownerv1.RequestState_name)
}

func (x *GetRequestRequest) Validate() error { return ownerv1.CheckID(x.GetId()) }

func (x *GetRequestResponse) Validate() error { return x.GetRequest().Validate() }

func (x *WaitRequestRequest) Validate() error {
	if err := ownerv1.CheckID(x.GetId()); err != nil {
		return err
	}
	if x.StateWas == nil {
		return nil
	}
	return ownerv1.CheckEnum("state_was", int32(x.GetStateWas()), ownerv1.RequestState_name)
}

func (x *WaitRequestResponse) Validate() error { return x.GetRequest().Validate() }

func (x *ListRequestsRequest) Validate() error { return ownerv1.CheckPage(x.After, x.GetLimit()) }

func (x *ListRequestsResponse) Validate() error {
	return ownerv1.CheckRequestPage(x.GetRequests(), x.Next)
}

func (x *AgentServiceGetPolicyRequest) Validate() error {
	if err := (&ownerv1.GetPolicyRequest{Version: x.Version}).Validate(); err != nil {
		return err
	}
	if err := ownerv1.CheckHash("if_not", x.IfNot); err != nil {
		return err
	}
	if x.Version != nil && x.IfNot != nil {
		return errors.New("version and if_not are both set, and if_not is for the head")
	}
	return nil
}

// Validate accepts an answer with no policy, which is what a request with if_not gets for a current head. A caller that
// sent no if_not has to refuse that itself, because only it knows.
func (x *AgentServiceGetPolicyResponse) Validate() error {
	if x.Policy == nil {
		return nil
	}
	return (&ownerv1.GetPolicyResponse{Policy: x.Policy}).Validate()
}

func (x *AgentServiceGetHostKeyRequest) Validate() error {
	return (&ownerv1.GetHostKeyRequest{Host: x.GetHost()}).Validate()
}

func (x *AgentServiceGetHostKeyResponse) Validate() error {
	return (&ownerv1.GetHostKeyResponse{KeyDoc: x.GetKeyDoc()}).Validate()
}

func (x *RequestCertRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetAsk(), maxAskDoc)
}

// Validate refuses any number of certificates but 1, because 1 ask names 1 command and gets 1 certificate.
func (x *RequestCertResponse) Validate() error {
	if n := len(x.GetCerts()); n != 1 {
		return fmt.Errorf("%d certs, want exactly 1", n)
	}
	for _, c := range x.GetCerts() {
		if err := ownerv1.CheckCert("cert", c); err != nil {
			return err
		}
	}
	return ownerv1.CheckTime("not_after", x.GetNotAfter())
}

func (x *JoinInviteRequest) Validate() error { return ownerv1.CheckJoin(x.GetJoin()) }

func (x *JoinInviteResponse) Validate() error {
	if err := ownerv1.CheckUpload(x.GetVerdict(), x.Refusal, "state", x.State != nil); err != nil {
		return err
	}
	if x.State == nil {
		return nil
	}
	return ownerv1.CheckEnum("state", int32(x.GetState()), ownerv1.InviteState_name)
}

func (*GetInviteRequest) Validate() error { return nil }

// Validate refuses a state that is not a known value, an invite that is absent or fails the signed check with the
// invite's cap, and reveals that [ownerv1.CheckReveals] refuses. The invite is required because the agent authenticates
// it by its token's invite_hash and takes the commitments it checks a reveal against from nowhere else.
func (x *GetInviteResponse) Validate() error {
	if err := ownerv1.CheckEnum("state", int32(x.GetState()), ownerv1.InviteState_name); err != nil {
		return err
	}
	if err := commonv1.ValidateSigned(x.GetInvite(), agentdoc.MaxInvite); err != nil {
		return fmt.Errorf("invite: %w", err)
	}
	return ownerv1.CheckReveals(x.GetReveals())
}

func (x *ProveInviteRequest) Validate() error { return ownerv1.CheckProof(x.GetProof()) }

func (x *ProveInviteResponse) Validate() error {
	return ownerv1.CheckVerdict(x.GetVerdict(), x.Refusal)
}
