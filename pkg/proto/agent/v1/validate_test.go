package agentv1_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	id   = "00112233445566778899aabbccddeeff"
	hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func ptr[T any](v T) *T { return &v }

func signed(payload int) *commonv1.Signed {
	return &commonv1.Signed{Payload: make([]byte, payload), Sig: make([]byte, 1)}
}

func reveals(n int) []*ownerv1.InviteReveal {
	var out []*ownerv1.InviteReveal
	for i := range n {
		out = append(out, &ownerv1.InviteReveal{Device: "d" + strconv.Itoa(10+i), Reveal: make([]byte, agentdoc.NonceSize)})
	}
	return out
}

func entry(object int, sigs int) *commonv1.Entry {
	e := &commonv1.Entry{Object: make([]byte, object)}
	for range sigs {
		e.Sigs = append(e.Sigs, make([]byte, 1))
	}
	return e
}

type validator interface{ Validate() error }

func access(edit func(*ownerv1.AccessRequest)) *ownerv1.AccessRequest {
	r := &ownerv1.AccessRequest{Request: signed(1), State: ownerv1.RequestState_REQUEST_STATE_PENDING}
	if edit != nil {
		edit(r)
	}
	return r
}

func noDocument(r *ownerv1.AccessRequest) { r.Request = nil }

func TestValidateRefusesWhatTheDocsLimit(t *testing.T) {
	const (
		pending   = ownerv1.RequestState_REQUEST_STATE_PENDING
		approved  = ownerv1.RequestState_REQUEST_STATE_APPROVED
		joined    = ownerv1.InviteState_INVITE_STATE_JOINED
		stored    = ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
		duplicate = ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
		refused   = ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED
	)
	tests := []struct {
		name string
		msg  validator
		want string // empty means the message is valid
	}{
		{"request document at 2 KiB", &agentv1.CreateRequestRequest{Request: signed(2048)}, ""},
		{"request document past 2 KiB", &agentv1.CreateRequestRequest{Request: signed(2049)}, "payload"},
		{"stored request", &agentv1.CreateRequestResponse{Verdict: stored, Id: ptr(id), State: ptr(pending)}, ""},
		{"duplicate request", &agentv1.CreateRequestResponse{Verdict: duplicate, Id: ptr(id), State: ptr(approved)}, ""},
		{"refused request with the cap", &agentv1.CreateRequestResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_CAP)}, ""},
		{"refused request with an id", &agentv1.CreateRequestResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_CAP), Id: ptr(id)}, "id is set exactly"},
		{"stored request with no id", &agentv1.CreateRequestResponse{Verdict: stored}, "id is set exactly"},
		{"stored request with a bad id", &agentv1.CreateRequestResponse{Verdict: stored, Id: ptr("x"), State: ptr(pending)}, "id is not"},
		{"stored request with no state", &agentv1.CreateRequestResponse{Verdict: stored, Id: ptr(id)}, "state is set exactly"},
		{"stored request with a state that is not a known value", &agentv1.CreateRequestResponse{Verdict: stored, Id: ptr(id), State: ptr(ownerv1.RequestState(9))}, "state is 9"},

		{"id of 30 characters", &agentv1.GetRequestRequest{Id: id[2:]}, "id"},
		{"id in upper case", &agentv1.GetRequestRequest{Id: strings.ToUpper(id)}, "id"},
		{"empty id", &agentv1.WaitRequestRequest{}, "id"},
		{"wait with no state", &agentv1.WaitRequestRequest{Id: id}, ""},
		{"wait for a state that is not a known value", &agentv1.WaitRequestRequest{Id: id, StateWas: ptr(ownerv1.RequestState(9))}, "state_was"},
		{"wait for the unspecified state", &agentv1.WaitRequestRequest{Id: id, StateWas: ptr(ownerv1.RequestState(0))}, "state_was"},
		{"request answer with a bad request", &agentv1.GetRequestResponse{Request: access(noDocument)}, "request"},
		{"waited request", &agentv1.WaitRequestResponse{Request: access(nil)}, ""},
		{"waited request with a bad request", &agentv1.WaitRequestResponse{Request: access(noDocument)}, "request"},

		{"requests limit 0", &agentv1.ListRequestsRequest{}, "limit"},
		{"requests limit 101", &agentv1.ListRequestsRequest{Limit: 101}, "limit"},
		{"requests limit 100", &agentv1.ListRequestsRequest{Limit: 100, After: ptr("c")}, ""},
		{"requests cursor that is present and empty", &agentv1.ListRequestsRequest{Limit: 1, After: ptr("")}, "after"},
		{"requests cursor of 129 bytes", &agentv1.ListRequestsRequest{Limit: 1, After: ptr(strings.Repeat("a", 129))}, "after"},
		{"requests cursor of 128 bytes", &agentv1.ListRequestsRequest{Limit: 1, After: ptr(strings.Repeat("a", 128))}, ""},
		{"requests cursor with a control character", &agentv1.ListRequestsRequest{Limit: 1, After: ptr("a\nb")}, "after"},
		{"empty page of requests", &agentv1.ListRequestsResponse{}, ""},
		{"101 requests", &agentv1.ListRequestsResponse{Requests: slices.Repeat([]*ownerv1.AccessRequest{access(nil)}, 101)}, "requests"},
		{"requests page with a bad request", &agentv1.ListRequestsResponse{Requests: []*ownerv1.AccessRequest{access(noDocument)}}, "request 0"},
		{"requests page with a bad cursor", &agentv1.ListRequestsResponse{Next: ptr("")}, "next"},

		{"policy head", &agentv1.AgentServiceGetPolicyRequest{}, ""},
		{"policy version 0", &agentv1.AgentServiceGetPolicyRequest{Version: ptr(uint64(0))}, "version"},
		{"policy version 2^53-1", &agentv1.AgentServiceGetPolicyRequest{Version: ptr(uint64(canon.MaxSafeInt))}, ""},
		{"policy version past 2^53-1", &agentv1.AgentServiceGetPolicyRequest{Version: ptr(uint64(canon.MaxSafeInt + 1))}, "version"},
		{"policy if_not that is bare hex", &agentv1.AgentServiceGetPolicyRequest{IfNot: ptr(hash[len("sha256:"):])}, "if_not"},
		{"policy version with if_not", &agentv1.AgentServiceGetPolicyRequest{Version: ptr(uint64(2)), IfNot: ptr(hash)}, "both"},
		{"policy answer with no document", &agentv1.AgentServiceGetPolicyResponse{}, ""},
		{"policy answer past the format cap", &agentv1.AgentServiceGetPolicyResponse{Policy: entry(commonv1.MaxGrantsObject+1, 1)}, "object"},
		{"host key of a bad host", &agentv1.AgentServiceGetHostKeyRequest{Host: "-o"}, "host"},
		{"host key answer past its cap", &agentv1.AgentServiceGetHostKeyResponse{KeyDoc: signed(2<<10 + 1)}, "payload"},

		{"ask document at 4 KiB", &agentv1.RequestCertRequest{Ask: signed(4096)}, ""},
		{"ask document past 4 KiB", &agentv1.RequestCertRequest{Ask: signed(4097)}, "payload"},
		{"1 certificate", &agentv1.RequestCertResponse{Certs: [][]byte{{1}}, NotAfter: 1}, ""},
		{"no certificates", &agentv1.RequestCertResponse{NotAfter: 1}, "certs"},
		{"2 certificates", &agentv1.RequestCertResponse{Certs: slices.Repeat([][]byte{{1}}, 2), NotAfter: 1}, "certs"},
		{"certificate past 4 KiB", &agentv1.RequestCertResponse{Certs: [][]byte{make([]byte, 4097)}, NotAfter: 1}, "cert is"},
		{"certificates with no end", &agentv1.RequestCertResponse{Certs: [][]byte{{1}}}, "not_after"},
		{"certificates ending past 2^53-1", &agentv1.RequestCertResponse{Certs: [][]byte{{1}}, NotAfter: canon.MaxSafeInt + 1}, "not_after"},

		{"join document with 2 signatures", &agentv1.JoinInviteRequest{Join: entry(2048, 2)}, ""},
		{"join document past 2 KiB", &agentv1.JoinInviteRequest{Join: entry(2049, 2)}, "object"},
		{"join document with 1 signature", &agentv1.JoinInviteRequest{Join: entry(1, 1)}, "signatures"},
		{"join document with 3 signatures", &agentv1.JoinInviteRequest{Join: entry(1, 3)}, "signatures"},
		{"joined invite", &agentv1.JoinInviteResponse{Verdict: stored, State: ptr(joined)}, ""},
		{"refused join", &agentv1.JoinInviteResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_STALE)}, ""},
		{"joined invite with no state", &agentv1.JoinInviteResponse{Verdict: stored}, "state is set exactly"},
		{"joined invite with a state that is not a known value", &agentv1.JoinInviteResponse{Verdict: stored, State: ptr(ownerv1.InviteState(9))}, "state is 9"},
		{"invite request", &agentv1.GetInviteRequest{}, ""},
		{"invite with a state that is not a known value", &agentv1.GetInviteResponse{State: 9}, "state"},
		{"invite answer with no invite", &agentv1.GetInviteResponse{State: joined}, "invite: payload is empty"},
		{"invite answer with the invite at the format cap and 16 reveals", &agentv1.GetInviteResponse{State: joined, Invite: signed(agentdoc.MaxInvite), Reveals: reveals(16)}, ""},
		{"invite answer with the invite past the format cap", &agentv1.GetInviteResponse{State: joined, Invite: signed(agentdoc.MaxInvite + 1)}, "payload"},
		{"invite answer with 17 reveals, which shows that it runs the reveal rules", &agentv1.GetInviteResponse{State: joined, Invite: signed(1), Reveals: reveals(17)}, "17 reveals"},
		{"proof of 32 bytes", &agentv1.ProveInviteRequest{Proof: make([]byte, 32)}, ""},
		{"proof of 31 bytes", &agentv1.ProveInviteRequest{Proof: make([]byte, 31)}, "proof is 31"},
		{"proof answer that disagrees with its refusal, which shows that it runs the verdict check", &agentv1.ProveInviteResponse{Verdict: refused}, "refusal is set exactly"},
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
