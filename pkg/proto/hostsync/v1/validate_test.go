package hostsyncv1_test

import (
	"slices"
	"strings"
	"testing"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	nonce    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hash     = "sha256:" + nonce
	audience = "an audience"
)

func ptr(s string) *string { return &s }

func entry(object int, sigs ...int) *commonv1.Entry {
	e := &commonv1.Entry{Object: make([]byte, object)}
	for _, n := range sigs {
		e.Sigs = append(e.Sigs, make([]byte, n))
	}
	return e
}

type validator interface{ Validate() error }

func TestValidateRefusesWhatTheDocsLimit(t *testing.T) {
	signed := &commonv1.Signed{Payload: []byte("p"), Sig: []byte("s")}
	tests := []struct {
		name string
		msg  validator
		want string // empty means the message is valid
	}{
		{"fetch is valid", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce, After: ptr(hash), AfterRecord: ptr(hash), Audience: ptr(audience)}, ""},
		{"fetch with nothing applied is valid", &hostsyncv1.FetchRequest{Nonce: nonce, Audience: ptr(audience)}, ""},
		{"audience is absent", &hostsyncv1.FetchRequest{Nonce: nonce}, "audience is 0 bytes"},
		{"previous is present and empty", &hostsyncv1.FetchRequest{Previous: ptr(""), Nonce: nonce}, "previous"},
		{"previous is in upper case", &hostsyncv1.FetchRequest{Previous: ptr("sha256:" + strings.ToUpper(nonce)), Nonce: nonce}, "previous"},
		{"previous is bare hex", &hostsyncv1.FetchRequest{Previous: ptr(nonce), Nonce: nonce}, "previous"},
		{"after is bare hex", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce, After: ptr(nonce)}, "after is"},
		{"after_record is bare hex", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce, AfterRecord: ptr(nonce)}, "after_record"},
		{"nonce is short", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce[:63]}, "nonce"},
		{"nonce is in upper case", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: strings.ToUpper(nonce)}, "nonce"},
		{"after is present and empty", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce, After: ptr("")}, "after is"},
		{"after_record is present and empty", &hostsyncv1.FetchRequest{Previous: ptr(hash), Nonce: nonce, AfterRecord: ptr("")}, "after_record"},
		{"audience at its cap is valid", &hostsyncv1.FetchRequest{Nonce: nonce, Audience: ptr(strings.Repeat("a", commonv1.MaxAudienceBytes))}, ""},
		{"audience is present and empty", &hostsyncv1.FetchRequest{Nonce: nonce, Audience: ptr("")}, "audience is 0 bytes"},
		{"audience of 225 bytes", &hostsyncv1.FetchRequest{Nonce: nonce, Audience: ptr(strings.Repeat("a", 225))}, "audience is 225 bytes"},
		{"report has no payload", &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Sig: []byte("s")}}, "payload"},
		{"login report has no signature", &hostsyncv1.PostLoginsRequest{Report: &commonv1.Signed{Payload: []byte("p")}}, "signature"},
		{"claims report is missing", &hostsyncv1.PostClaimsRequest{}, "payload"},
		{"report payload at its cap", &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: make([]byte, commonv1.MaxAppliedDocBytes), Sig: []byte("s")}}, ""},
		{"login report payload at its cap", &hostsyncv1.PostLoginsRequest{Report: &commonv1.Signed{Payload: make([]byte, commonv1.MaxLoginsDocBytes), Sig: []byte("s")}}, ""},
		{"claims report payload at its cap", &hostsyncv1.PostClaimsRequest{Report: &commonv1.Signed{Payload: make([]byte, commonv1.MaxClaimsDocBytes), Sig: []byte("s")}}, ""},
		// The sizes are written out, so that a swap of the cap constants fails a row and not only the rows at the caps.
		{"report payload of 17,409 bytes", &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: make([]byte, 17<<10+1), Sig: []byte("s")}}, "over the 17408"},
		{"login report payload of 458,753 bytes", &hostsyncv1.PostLoginsRequest{Report: &commonv1.Signed{Payload: make([]byte, 448<<10+1), Sig: []byte("s")}}, "over the 458752"},
		{"claims report payload of 327,681 bytes", &hostsyncv1.PostClaimsRequest{Report: &commonv1.Signed{Payload: make([]byte, 320<<10+1), Sig: []byte("s")}}, "over the 327680"},
		{"report signature of 4,097 bytes", &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: []byte("p"), Sig: make([]byte, 4097)}}, "over the 4096"},
		{"report is valid", &hostsyncv1.ReportRequest{Report: signed}, ""},
		{"no records", &hostsyncv1.PostRecordsRequest{}, "no records"},
		{"too many records", &hostsyncv1.PostRecordsRequest{Entries: repeat(entry(1, 1), commonv1.MaxPostRecords+1)}, "over the"},
		{"record has no object", &hostsyncv1.PostRecordsRequest{Entries: repeat(entry(0, 1), 1)}, "no object"},
		{"record that is absent", &hostsyncv1.PostRecordsRequest{Entries: []*commonv1.Entry{nil}}, "no object"},
		{"record object past 64 KiB", &hostsyncv1.PostRecordsRequest{Entries: repeat(entry(commonv1.MaxRecordObject+1), 1)}, "object"},
		{"record with 17 signatures", &hostsyncv1.PostRecordsRequest{Entries: repeat(entry(1, make([]int, 17)...), 1)}, "signatures"},
		{"signature past 4,096 bytes", &hostsyncv1.PostRecordsRequest{Entries: repeat(entry(1, commonv1.MaxSigBytes+1), 1)}, "signature 0"},
		{"records answer is empty", answer(&hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{}}), "empty"},
		{"many small records with 16 signatures each", answer(&hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{
			Entries: repeat(entry(1, repeat16(commonv1.MaxSigBytes)...), 9)}}), "encode to"},
		{"records answer of 1 largest record", answer(&hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{
			Entries: repeat(entry(commonv1.MaxRecordObject, repeat16(commonv1.MaxSigBytes)...), 1)}}), ""},
		{"no verdicts", &hostsyncv1.PostRecordsResponse{}, "verdicts"},
		{"17 verdicts", &hostsyncv1.PostRecordsResponse{Verdicts: slices.Repeat([]hostsyncv1.RecordVerdict{1}, 17)}, "verdicts"},
		{"verdict that is not a known value", &hostsyncv1.PostRecordsResponse{Verdicts: []hostsyncv1.RecordVerdict{1, 7}}, "known value"},
		{"unspecified verdict", &hostsyncv1.PostRecordsResponse{Verdicts: []hostsyncv1.RecordVerdict{0}}, "unspecified"},
		{"3 known verdicts", &hostsyncv1.PostRecordsResponse{Verdicts: []hostsyncv1.RecordVerdict{1, 2, 3}}, ""},
		{"grants entry with an empty object", answer(&hostsyncv1.FetchResponse_Grants{Grants: entry(0, 1)}), "no object"},
		{"grants object past 4 MiB", answer(&hostsyncv1.FetchResponse_Grants{Grants: entry(commonv1.MaxGrantsObject + 1)}), "object"},
		{"largest proof and signature", answer(&hostsyncv1.FetchResponse_Proof{Proof: &hostsyncv1.Proof{
			Proof: make([]byte, commonv1.MaxProofDocBytes), Sig: make([]byte, commonv1.MaxProofSigBytes)}}), ""},
		{"proof 1 base64 group past its cap", answer(&hostsyncv1.FetchResponse_Proof{Proof: &hostsyncv1.Proof{
			Proof: make([]byte, commonv1.MaxProofDocBytes+3), Sig: make([]byte, commonv1.MaxProofSigBytes)}}), "base64"},
		{"proof has no document", answer(&hostsyncv1.FetchResponse_Proof{Proof: &hostsyncv1.Proof{Sig: []byte("s")}}), "empty"},
		{"proof has no signature", answer(&hostsyncv1.FetchResponse_Proof{Proof: &hostsyncv1.Proof{Proof: []byte("p")}}), "empty"},
		{"nothing to fetch", &hostsyncv1.FetchResponse{}, ""},
		{"get policy with no version", &hostsyncv1.HostSyncServiceGetPolicyRequest{}, "version"},
		{"get policy with a version of 2^53", &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: 1 << 53}, "version"},
		{"get policy with a version of 2^53-1", &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: 1<<53 - 1}, ""},
		{"get policy with a version and the hash of its document", &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: 7, IfNot: ptr(hash)}, ""},
		{"get policy with an empty if_not", &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: 7, IfNot: ptr("")}, "if_not"},
		{"get policy answer with a policy past 4 MiB", &hostsyncv1.HostSyncServiceGetPolicyResponse{Policy: entry(commonv1.MaxGrantsObject + 1), Head: 7}, "object"},
		{"get policy answer with the head and no policy", &hostsyncv1.HostSyncServiceGetPolicyResponse{Head: 7}, ""},
		{"get policy answer with a head of 2^53", &hostsyncv1.HostSyncServiceGetPolicyResponse{Head: 1 << 53}, "head"},
		{"get policy answer with no head", &hostsyncv1.HostSyncServiceGetPolicyResponse{Policy: entry(1, 1)}, "head"},
		{"list pending with no limit", &hostsyncv1.HostSyncServiceListPendingRequest{}, "limit"},
		{"list pending answer with an empty request", &hostsyncv1.HostSyncServiceListPendingResponse{Requests: []*ownerv1.AccessRequest{{}}}, "request 0"},
		{"approve with an id that is not hex and a certificate", &hostsyncv1.HostSyncServiceApproveRequest{Id: "x", Cert: []byte{1}}, "id"},
		{"approve answer that is refused with no refusal", &hostsyncv1.HostSyncServiceApproveResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED}, "refusal is set exactly"},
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

func repeat16(n int) []int {
	out := make([]int, commonv1.MaxEntrySigs)
	for i := range out {
		out[i] = n
	}
	return out
}

func repeat(e *commonv1.Entry, n int) []*commonv1.Entry {
	out := make([]*commonv1.Entry, n)
	for i := range out {
		out[i] = e
	}
	return out
}

func answer(a any) *hostsyncv1.FetchResponse {
	r := &hostsyncv1.FetchResponse{}
	switch v := a.(type) {
	case *hostsyncv1.FetchResponse_Grants:
		r.Answer = v
	case *hostsyncv1.FetchResponse_Records:
		r.Answer = v
	case *hostsyncv1.FetchResponse_Proof:
		r.Answer = v
	}
	return r
}
