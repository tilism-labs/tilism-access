package hostsyncv1

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (x *ReportRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetReport(), commonv1.MaxAppliedDocBytes)
}

func (x *PostLoginsRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetReport(), commonv1.MaxLoginsDocBytes)
}

func (x *PostClaimsRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetReport(), commonv1.MaxClaimsDocBytes)
}

func (x *PostRecordsRequest) Validate() error {
	n := len(x.GetEntries())
	if n == 0 {
		return errors.New("no records")
	}
	if n > commonv1.MaxPostRecords {
		return fmt.Errorf("%d records, over the %d limit", n, commonv1.MaxPostRecords)
	}
	return commonv1.ValidateRecords(x.GetEntries())
}

// Validate refuses a previous, after or after_record that is not "sha256:" and 64 lowercase hex characters, and a nonce
// that is not 64 lowercase hex characters. previous, after, after_record and an audience may be absent, but not empty,
// and an audience is at most commonv1.MaxAudienceBytes. Its grammar and its equality with an audience that the
// coordinator writes are the coordinator's checks.
func (x *FetchRequest) Validate() error {
	if x.Previous != nil && !names.ValidPreviousHash(x.GetPrevious()) {
		return errors.New("previous is not sha256: and 64 lowercase hex characters")
	}
	if !names.ValidHex32(x.GetNonce()) {
		return errors.New("nonce is not 64 lowercase hex characters")
	}
	if x.After != nil && !names.ValidPreviousHash(x.GetAfter()) {
		return errors.New("after is not sha256: and 64 lowercase hex characters")
	}
	if x.AfterRecord != nil && !names.ValidPreviousHash(x.GetAfterRecord()) {
		return errors.New("after_record is not sha256: and 64 lowercase hex characters")
	}
	if x.Audience != nil {
		if n := len(x.GetAudience()); n == 0 || n > commonv1.MaxAudienceBytes {
			return fmt.Errorf("audience is %d bytes, want 1 to %d", n, commonv1.MaxAudienceBytes)
		}
	}
	return nil
}

// Validate refuses an answer that is over its limits. The client calls it on what a coordinator sent, because the
// message cap alone allows more than any 1 answer may hold.
func (x *FetchResponse) Validate() error {
	switch a := x.GetAnswer().(type) {
	case nil:
		return nil
	case *FetchResponse_Grants:
		return commonv1.ValidateEntry(a.Grants, commonv1.MaxGrantsObject)
	case *FetchResponse_Records:
		return a.Records.validate()
	case *FetchResponse_Proof:
		return a.Proof.validate()
	default:
		return fmt.Errorf("unknown answer %T", a)
	}
}

func (r *Records) validate() error {
	if len(r.GetEntries()) == 0 {
		return errors.New("records answer is empty")
	}
	return commonv1.ValidateRecordPage(r.GetEntries())
}

func (p *Proof) validate() error {
	if len(p.GetProof()) == 0 || len(p.GetSig()) == 0 {
		return errors.New("proof or its signature is empty")
	}
	if n := commonv1.Base64Len(len(p.GetProof())) + commonv1.Base64Len(len(p.GetSig())); n > commonv1.MaxProofWire {
		return fmt.Errorf("proof and signature are %d bytes as base64, over the %d limit", n, commonv1.MaxProofWire)
	}
	return nil
}

// Validate refuses a version outside 1 to 2^53-1 and an if_not that is present and not a hash. Unlike
// AgentService's GetPolicy, a request may set both, because if_not names the document of version.
func (x *HostSyncServiceGetPolicyRequest) Validate() error {
	if err := ownerv1.CheckTime("version", x.GetVersion()); err != nil {
		return err
	}
	return ownerv1.CheckHash("if_not", x.IfNot)
}

// Validate refuses a policy that is set and over its limits, and a head outside 1 to 2^53-1. An unset policy is legal,
// which is what a request with if_not gets for a current host. A caller that sent no if_not has to refuse that itself,
// because only it knows.
func (x *HostSyncServiceGetPolicyResponse) Validate() error {
	if x.Policy != nil {
		if err := (&ownerv1.GetPolicyResponse{Policy: x.Policy}).Validate(); err != nil {
			return err
		}
	}
	return ownerv1.CheckTime("head", x.GetHead())
}

func (x *HostSyncServiceListPendingRequest) Validate() error {
	return (&approverv1.ListPendingRequest{After: x.After, Limit: x.GetLimit()}).Validate()
}

func (x *HostSyncServiceListPendingResponse) Validate() error {
	return (&approverv1.ListPendingResponse{Requests: x.GetRequests(), Next: x.Next}).Validate()
}

func (x *HostSyncServiceApproveRequest) Validate() error {
	return (&approverv1.ApproveRequest{Id: x.GetId(), Cert: x.GetCert()}).Validate()
}

func (x *HostSyncServiceApproveResponse) Validate() error {
	return (&approverv1.ApproveResponse{Verdict: x.GetVerdict(), Refusal: x.Refusal}).Validate()
}

func (*ReportResponse) Validate() error { return nil }

func (*PostLoginsResponse) Validate() error { return nil }

func (*PostClaimsResponse) Validate() error { return nil }

// Validate refuses a response with no verdicts, more verdicts than a call may upload records, or a verdict that is not
// 1 of the 3 known values, which protojson would otherwise accept as any number. The caller still has to check that
// there is 1 verdict per record it sent, which only it knows.
func (x *PostRecordsResponse) Validate() error {
	n := len(x.GetVerdicts())
	if n == 0 || n > commonv1.MaxPostRecords {
		return fmt.Errorf("%d verdicts, want 1 to %d", n, commonv1.MaxPostRecords)
	}
	for i, v := range x.GetVerdicts() {
		switch v {
		case RecordVerdict_RECORD_VERDICT_STORED, RecordVerdict_RECORD_VERDICT_DUPLICATE, RecordVerdict_RECORD_VERDICT_REFUSED:
		case RecordVerdict_RECORD_VERDICT_UNSPECIFIED:
			return fmt.Errorf("verdict %d is unspecified", i)
		default:
			return fmt.Errorf("verdict %d is %d, which is not a known value", i, int32(v))
		}
	}
	return nil
}
