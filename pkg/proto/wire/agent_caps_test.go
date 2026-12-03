package wire_test

import (
	"slices"
	"testing"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

type capCase struct {
	method   string
	req, res int
	largest  checkedMessage
	isAnswer bool
}

func checkCaps(t *testing.T, svc protoreflect.ServiceDescriptor, tests []capCase) {
	t.Helper()
	if want := svc.Methods().Len(); len(tests) != want {
		t.Fatalf("the table has %d methods and %s has %d", len(tests), svc.Name(), want)
	}
	for _, tc := range tests {
		t.Run(tc.method, func(t *testing.T) {
			req, res, err := wire.Caps(connect.Spec{Schema: svc.Methods().ByName(protoreflect.Name(tc.method))})
			if err != nil {
				t.Fatal(err)
			}
			if wantReq, wantRes := orDefault(tc.req), orDefault(tc.res); req != wantReq || res != wantRes {
				t.Errorf("caps are %d and %d, want %d and %d", req, res, wantReq, wantRes)
			}
			if tc.largest == nil {
				return
			}
			if err := tc.largest.Validate(); err != nil {
				t.Fatalf("the largest message is not a legal one: %v", err)
			}
			b, err := protojson.Marshal(tc.largest)
			if err != nil {
				t.Fatal(err)
			}
			limit := req
			if tc.isAnswer {
				limit = res
			}
			if len(b) > limit {
				t.Errorf("the largest legal message is %d bytes, over its cap of %d", len(b), limit)
			}
		})
	}
}

func TestAgentCapsAreTheFormatCapsAndTheLargestLegalMessagesFit(t *testing.T) {
	worst := worstAccessRequest()
	svc := agentv1.File_tilism_access_agent_v1_agent_proto.Services().ByName("AgentService")
	checkCaps(t, svc, []capCase{
		{"CreateRequest", 0, 0, &agentv1.CreateRequestRequest{Request: worstSigned(agentRequestDoc)}, false},
		{"GetRequest", 0, 0, &agentv1.GetRequestResponse{Request: worst}, true},
		{"WaitRequest", 0, 0, &agentv1.WaitRequestResponse{Request: worst}, true},
		{"ListRequests", 0, pageWireMax, &agentv1.ListRequestsResponse{Requests: slices.Repeat([]*ownerv1.AccessRequest{worst}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"GetPolicy", 0, commonv1.GrantsEntryWireMax, &agentv1.AgentServiceGetPolicyResponse{Policy: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"GetHostKey", 0, 0, nil, false},
		{"RequestCert", 0, 0, &agentv1.RequestCertResponse{Certs: [][]byte{make([]byte, ownerv1.MaxCert)}, NotAfter: canon.MaxSafeInt}, true},
		{"JoinInvite", 0, 0, &agentv1.JoinInviteRequest{Join: &commonv1.Entry{Object: make([]byte, 2<<10), Sigs: slices.Repeat([][]byte{make([]byte, commonv1.MaxSigBytes)}, 2)}}, false},
		{"GetInvite", 0, 0, &agentv1.GetInviteResponse{State: ownerv1.InviteState_INVITE_STATE_JOINED, Invite: worstSigned(agentdoc.MaxInvite), Reveals: worstReveals()}, true},
		{"ProveInvite", 0, 0, nil, false},
	})
}

func TestApproverCapsAreTheFormatCapsAndTheLargestLegalMessagesFit(t *testing.T) {
	records := slices.Repeat([]*commonv1.Entry{worstEntry(commonv1.MaxRecordObject)}, commonv1.MaxPostRecords)
	svc := approverv1.File_tilism_access_approver_v1_approver_proto.Services().ByName("ApproverService")
	checkCaps(t, svc, []capCase{
		{"ListPending", 0, pageWireMax, &approverv1.ListPendingResponse{Requests: slices.Repeat([]*ownerv1.AccessRequest{worstAccessRequest()}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"Approve", 0, 0, &approverv1.ApproveRequest{Id: "00112233445566778899aabbccddeeff", Cert: make([]byte, ownerv1.MaxCert)}, false},
		{"GetPolicy", 0, commonv1.GrantsEntryWireMax, &approverv1.ApproverServiceGetPolicyResponse{Policy: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"GetGrants", 0, commonv1.GrantsEntryWireMax, &approverv1.ApproverServiceGetGrantsResponse{Grants: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"ListPendingGrants", 0, 0, &approverv1.ListPendingGrantsResponse{Grants: slices.Repeat([]*approverv1.PendingGrant{worstPendingGrant()}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"Cosign", commonv1.GrantsEntryWireMax, 0, &approverv1.CosignRequest{Grants: worstEntry(commonv1.MaxGrantsObject)}, false},
		{"PostRecords", commonv1.PostRecordsWireMax, 0, &approverv1.ApproverServicePostRecordsRequest{Entries: records}, false},
	})
}

const (
	pageWireMax     = 2 << 20
	agentRequestDoc = 2 << 10
)

func worstAccessRequest() *ownerv1.AccessRequest {
	return &ownerv1.AccessRequest{
		Request:  worstSigned(agentRequestDoc),
		State:    ownerv1.RequestState_REQUEST_STATE_APPROVED,
		Approval: &ownerv1.AccessRequest_Cert{Cert: make([]byte, ownerv1.MaxCert)},
	}
}

func worstCursor() *string {
	s := string(slices.Repeat([]byte("c"), 128))
	return &s
}

func worstPendingGrant() *approverv1.PendingGrant {
	return &approverv1.PendingGrant{
		Server: string(slices.Repeat([]byte("a"), 62)) + ".a",
		Hash:   "sha256:" + string(slices.Repeat([]byte("f"), 64)),
	}
}
