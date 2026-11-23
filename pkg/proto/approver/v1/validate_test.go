package approverv1_test

import (
	"slices"
	"strings"
	"testing"

	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	id   = "00112233445566778899aabbccddeeff"
	hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func ptr[T any](v T) *T { return &v }

func entry(object int) *commonv1.Entry {
	return &commonv1.Entry{Object: make([]byte, object), Sigs: [][]byte{{1}}}
}

type validator interface{ Validate() error }

func TestValidateRefusesWhatTheDocsLimit(t *testing.T) {
	const (
		stored  = ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
		refused = ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED
	)
	tests := []struct {
		name string
		msg  validator
		want string // empty means the message is valid
	}{
		{"pending limit 0", &approverv1.ListPendingRequest{}, "limit"},
		{"pending limit 101", &approverv1.ListPendingRequest{Limit: 101}, "limit"},
		{"pending limit 100", &approverv1.ListPendingRequest{Limit: 100, After: ptr("c")}, ""},
		{"pending cursor that is present and empty", &approverv1.ListPendingRequest{Limit: 1, After: ptr("")}, "after"},
		{"empty page of pending requests", &approverv1.ListPendingResponse{}, ""},
		{"pending page with a bad request", &approverv1.ListPendingResponse{Requests: []*ownerv1.AccessRequest{{}}}, "request 0"},

		{"approval", &approverv1.ApproveRequest{Id: id, Cert: []byte{1}}, ""},
		{"approval with a certificate of 4,096 bytes", &approverv1.ApproveRequest{Id: id, Cert: make([]byte, 4096)}, ""},
		{"approval with a certificate past 4,096 bytes", &approverv1.ApproveRequest{Id: id, Cert: make([]byte, 4097)}, "cert"},
		{"approval of a bad id", &approverv1.ApproveRequest{Id: "x", Cert: []byte{1}}, "id"},
		{"stored approval", &approverv1.ApproveResponse{Verdict: stored}, ""},
		{"refused approval with no refusal", &approverv1.ApproveResponse{Verdict: refused}, "refusal is set exactly"},

		{"policy version with if_not", &approverv1.ApproverServiceGetPolicyRequest{Version: ptr(uint64(2)), IfNot: ptr(hash)}, "both"},
		{"policy answer with no document", &approverv1.ApproverServiceGetPolicyResponse{}, ""},
		{"policy answer past the format cap", &approverv1.ApproverServiceGetPolicyResponse{Policy: entry(commonv1.MaxGrantsObject + 1)}, "object"},
		{"grants of a bad server", &approverv1.ApproverServiceGetGrantsRequest{Server: "-o"}, "server"},
		{"grants answer past 4 MiB", &approverv1.ApproverServiceGetGrantsResponse{Grants: entry(commonv1.MaxGrantsObject + 1)}, "object"},
		{"no records", &approverv1.ApproverServicePostRecordsRequest{}, "records"},
		{"no results", &approverv1.ApproverServicePostRecordsResponse{}, "results"},

		{"pending grants limit 0", &approverv1.ListPendingGrantsRequest{}, "limit"},
		{"pending grants limit 100", &approverv1.ListPendingGrantsRequest{Limit: 100}, ""},
		{"empty page of pending grants", &approverv1.ListPendingGrantsResponse{}, ""},
		{"pending grants page", &approverv1.ListPendingGrantsResponse{Grants: []*approverv1.PendingGrant{{Server: "web1", Hash: hash}}, Next: ptr("c")}, ""},
		{"pending grants past 100", &approverv1.ListPendingGrantsResponse{Grants: slices.Repeat([]*approverv1.PendingGrant{{Server: "web1", Hash: hash}}, 101)}, "grants"},
		{"pending grants of a bad server", &approverv1.ListPendingGrantsResponse{Grants: []*approverv1.PendingGrant{{Server: "a_b", Hash: hash}}}, "server"},
		{"pending grants with a hash that is bare hex", &approverv1.ListPendingGrantsResponse{Grants: []*approverv1.PendingGrant{{Server: "web1", Hash: hash[len("sha256:"):]}}}, "hash"},
		{"pending grants with a bad cursor", &approverv1.ListPendingGrantsResponse{Next: ptr("")}, "next"},

		{"cosigned document at 4 MiB", &approverv1.CosignRequest{Grants: entry(commonv1.MaxGrantsObject)}, ""},
		{"cosigned document past 4 MiB", &approverv1.CosignRequest{Grants: entry(commonv1.MaxGrantsObject + 1)}, "object"},
		{"stored cosign", &approverv1.CosignResponse{Verdict: stored, Hash: ptr(hash)}, ""},
		{"stored cosign with no hash", &approverv1.CosignResponse{Verdict: stored}, "hash"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.msg.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("got %v, want valid", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
