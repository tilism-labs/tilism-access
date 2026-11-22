package cav1_test

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	lease  = "00112233445566778899aabbccddeeff"
	hash   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
)

func ptr[T any](v T) *T { return &v }

func signed(payload int) *commonv1.Signed {
	return &commonv1.Signed{Payload: make([]byte, payload), Sig: make([]byte, 1)}
}

func binding(object, sigs int) *commonv1.Entry {
	e := &commonv1.Entry{Object: make([]byte, object)}
	for range sigs {
		e.Sigs = append(e.Sigs, []byte{1})
	}
	return e
}

func keyLine(t *testing.T) string {
	t.Helper()
	k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

type validator interface{ Validate() error }

func TestValidateRefusesWhatTheDocsLimit(t *testing.T) {
	key := keyLine(t)
	askJob := func(agent string, payload int) *cav1.Job {
		return &cav1.Job{Key: hash, Work: &cav1.Job_Ask{Ask: &cav1.AskJob{Agent: agent, Ask: signed(payload)}}}
	}
	bindJob := func(tenant string, threshold uint32) *cav1.Job {
		return &cav1.Job{Key: hash, Work: &cav1.Job_Bind{Bind: &cav1.BindJob{Tenant: tenant, AdminKeys: []string{key}, Threshold: threshold, Nonce: make([]byte, cav1.NonceLen)}}}
	}
	bindJobNonce := func(n int) *cav1.Job {
		j := bindJob(tenant, 1)
		j.GetBind().Nonce = make([]byte, n)
		return j
	}
	poll := func(jobs ...*cav1.Job) *cav1.PollResponse {
		return &cav1.PollResponse{Jobs: jobs, PolicyVersion: ptr(uint64(1)), PolicyHash: ptr(hash)}
	}
	post := func(result func(*cav1.PostResultRequest)) *cav1.PostResultRequest {
		r := &cav1.PostResultRequest{LeaseId: lease, Key: hash, PolicyVersion: ptr(uint64(1)), PolicyHash: ptr(hash)}
		result(r)
		return r
	}
	cert := func(c []byte) func(*cav1.PostResultRequest) {
		return func(r *cav1.PostResultRequest) { r.Result = &cav1.PostResultRequest_Cert{Cert: c} }
	}
	tests := []struct {
		name string
		msg  validator
		want string // empty means the message is valid
	}{
		{"lease with a policy", &cav1.LeaseRequest{LeaseId: lease, PolicyVersion: ptr(uint64(1)), PolicyHash: ptr(hash)}, ""},
		{"lease of the vendor tenant with no policy", &cav1.LeaseRequest{LeaseId: lease}, ""},
		{"lease id in upper case", &cav1.LeaseRequest{LeaseId: strings.ToUpper(lease)}, "lease_id"},
		{"lease with a version and no hash", &cav1.LeaseRequest{LeaseId: lease, PolicyVersion: ptr(uint64(1))}, "set together"},
		{"lease with version 0", &cav1.LeaseRequest{LeaseId: lease, PolicyVersion: ptr(uint64(0)), PolicyHash: ptr(hash)}, "policy_version"},
		{"lease with a hash that is bare hex", &cav1.LeaseRequest{LeaseId: lease, PolicyVersion: ptr(uint64(1)), PolicyHash: ptr(hash[len("sha256:"):])}, "policy_hash"},

		{"poll with an id of 30 characters", &cav1.PollRequest{LeaseId: lease[2:]}, "lease_id"},
		{"poll answer with no jobs", poll(), ""},
		{"poll answer with 64 ask jobs", poll(slices.Repeat([]*cav1.Job{askJob("deploy", 4096)}, 64)...), ""},
		{"poll answer with 64 bind jobs and no policy", &cav1.PollResponse{Jobs: slices.Repeat([]*cav1.Job{bindJob(tenant, 1)}, 64)}, ""},
		{"poll answer with a bind job and a policy", poll(bindJob(tenant, 1)), "bind jobs come with a policy"},
		{"poll answer with an ask job and a bind job", poll(askJob("deploy", 1), bindJob(tenant, 1)), "another kind"},
		{"poll answer with an ask job and no policy", &cav1.PollResponse{Jobs: []*cav1.Job{askJob("deploy", 1)}}, "ask jobs come with no policy"},
		{"poll answer with 65 jobs", poll(slices.Repeat([]*cav1.Job{askJob("deploy", 1)}, 65)...), "jobs"},
		{"poll answer with a hash and no version", &cav1.PollResponse{PolicyHash: ptr(hash)}, "set together"},
		{"job whose key is a cursor", &cav1.PollResponse{Jobs: []*cav1.Job{{Key: "c", Work: askJob("deploy", 1).Work}}}, "key"},
		{"job with no work", poll(&cav1.Job{Key: hash}), "no work"},
		{"ask job of an agent named owner, which is no agent name", poll(askJob("owner", 1)), "agent"},
		{"ask job past 4 KiB", poll(askJob("deploy", 4097)), "payload"},
		{"bind job of a tenant in upper case", &cav1.PollResponse{Jobs: []*cav1.Job{bindJob(strings.ToUpper(tenant), 1)}}, "tenant"},
		{"bind job of the vendor tenant", &cav1.PollResponse{Jobs: []*cav1.Job{bindJob(cav1.VendorTenant, 1)}}, "vendor tenant"},
		{"bind job with a threshold of 0", &cav1.PollResponse{Jobs: []*cav1.Job{bindJob(tenant, 0)}}, "anchor"},
		{"bind job with a nonce of 31 bytes", &cav1.PollResponse{Jobs: []*cav1.Job{bindJobNonce(cav1.NonceLen - 1)}}, "nonce"},

		{"certificate result", post(cert([]byte{1})), ""},
		{"refusal result", post(func(r *cav1.PostResultRequest) {
			r.Result = &cav1.PostResultRequest_Refusal{Refusal: ownerv1.Refusal_REFUSAL_REVOKED}
		}), ""},
		{"binding result of a bind job, with no policy", &cav1.PostResultRequest{LeaseId: lease, Key: hash, Result: &cav1.PostResultRequest_Binding{Binding: binding(64<<10, 2)}}, ""},
		{"result with a bad lease id", &cav1.PostResultRequest{LeaseId: "x", Key: hash, Result: &cav1.PostResultRequest_Cert{Cert: []byte{1}}}, "lease_id"},
		{"result whose key is empty", &cav1.PostResultRequest{LeaseId: lease, Result: &cav1.PostResultRequest_Cert{Cert: []byte{1}}}, "key"},
		{"result that is unset", post(func(*cav1.PostResultRequest) {}), "unset"},
		{"certificate result that is empty", post(cert(nil)), "cert"},
		{"refusal result of a check that the CA does not run", post(func(r *cav1.PostResultRequest) {
			r.Result = &cav1.PostResultRequest_Refusal{Refusal: ownerv1.Refusal_REFUSAL_LIMIT}
		}), "refusal"},
		{"certificate result with no policy", &cav1.PostResultRequest{LeaseId: lease, Key: hash, Result: &cav1.PostResultRequest_Cert{Cert: []byte{1}}}, "cert result sets"},
		{"binding result past 64 KiB", &cav1.PostResultRequest{LeaseId: lease, Key: hash, Result: &cav1.PostResultRequest_Binding{Binding: binding(64<<10+1, 2)}}, "object"},
		{"binding result with 1 signature", &cav1.PostResultRequest{LeaseId: lease, Key: hash, Result: &cav1.PostResultRequest_Binding{Binding: binding(1, 1)}}, "signatures"},
		{"binding result with a policy", post(func(r *cav1.PostResultRequest) {
			r.Result = &cav1.PostResultRequest_Binding{Binding: binding(1, 2)}
		}), "binding result sets no"},
		{"result with a version and no hash", &cav1.PostResultRequest{LeaseId: lease, Key: hash, Result: &cav1.PostResultRequest_Cert{Cert: []byte{1}}, PolicyVersion: ptr(uint64(1))}, "set together"},

		{"policy version 0", &cav1.CAServiceGetPolicyRequest{Version: ptr(uint64(0))}, "version"},
		{"policy answer past the format cap", &cav1.CAServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: make([]byte, commonv1.MaxGrantsObject+1)}}, "object"},

		{"records from the start", &cav1.GetRecordsRequest{}, ""},
		{"records after a cursor that is not a record ID", &cav1.GetRecordsRequest{After: ptr("c")}, "after"},
		{"empty page of records", &cav1.GetRecordsResponse{}, ""},
		{"records page past 512 KiB", &cav1.GetRecordsResponse{Entries: slices.Repeat([]*commonv1.Entry{{Object: make([]byte, commonv1.MaxRecordObject)}}, 7)}, "encode"},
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
