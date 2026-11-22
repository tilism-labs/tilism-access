package cav1

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const (
	// VendorTenant is the tenant that the coordinator reserves for the hosted CA's bind jobs. No customer tenant has
	// it, and the coordinator takes its relay key from its own configuration.
	VendorTenant = "00000000-0000-0000-0000-000000000000"

	// MaxJobs is the most jobs that 1 Poll answers with.
	MaxJobs = 64

	// MaxBindingDoc is 64 KiB, above what a binding holds: a tenant, a threshold and 18 key lines of [names.MaxKeyLine]
	// bytes, each up to twice that as escaped JSON.
	MaxBindingDoc = 64 << 10

	// NonceLen is the length of the random nonce that a tilism ca managed run sends in its bind job, which the binding
	// document covers.
	NonceLen = 32

	// bindingSigs is the signatures of a binding: the new routine_ca key's, which proves that the hosted CA holds it, and
	// the vendor relay key's, which a coordinator cannot make.
	bindingSigs = 2
)

func (x *LeaseRequest) Validate() error {
	if err := ownerv1.CheckID(x.GetLeaseId()); err != nil {
		return fmt.Errorf("lease_id: %w", err)
	}
	return checkPolicy(x.PolicyVersion, x.PolicyHash)
}

func (*LeaseResponse) Validate() error { return nil }

func (x *PollRequest) Validate() error {
	if err := ownerv1.CheckID(x.GetLeaseId()); err != nil {
		return fmt.Errorf("lease_id: %w", err)
	}
	return nil
}

// Validate refuses more than [MaxJobs] jobs, a job that [Job.validate] refuses, a batch of both kinds of job, which no
// tenant could be given, and a policy that [checkPolicy] refuses. No jobs passes. An ask job needs a policy and a bind
// job has none, because only the vendor tenant has none and its jobs are all bind jobs.
func (x *PollResponse) Validate() error {
	if n := len(x.GetJobs()); n > MaxJobs {
		return fmt.Errorf("%d jobs, over the %d limit", n, MaxJobs)
	}
	for i, j := range x.GetJobs() {
		if err := j.validate(); err != nil {
			return fmt.Errorf("job %d: %w", i, err)
		}
		if (j.GetAsk() != nil) != (x.GetJobs()[0].GetAsk() != nil) {
			return fmt.Errorf("job %d is of another kind than job 0, and a tenant has only 1 kind", i)
		}
	}
	if err := checkPolicy(x.PolicyVersion, x.PolicyHash); err != nil {
		return err
	}
	if len(x.GetJobs()) > 0 {
		switch ask := x.GetJobs()[0].GetAsk() != nil; {
		case ask && x.PolicyVersion == nil:
			return errors.New("ask jobs come with no policy_version and policy_hash")
		case !ask && x.PolicyVersion != nil:
			return errors.New("bind jobs come with a policy_version and policy_hash, and only the vendor tenant has bind jobs, which has no policy")
		}
	}
	return nil
}

// validate refuses a key that is not a hash and a job whose work is unset or fails its own check: an ask is held to the
// rules of [agentv1.RequestCertRequest], an anchor to [policydoc.CheckAnchor], and a bind job's nonce is [NonceLen]
// bytes.
func (j *Job) validate() error {
	key := j.GetKey()
	if err := ownerv1.CheckHash("key", &key); err != nil {
		return err
	}
	// The members are read through their getters, because a oneof's wrapper can hold nil.
	switch w := j.GetWork().(type) {
	case *Job_Ask:
		if !policydoc.ValidAgentName(j.GetAsk().GetAgent()) {
			return errors.New("agent is not an agent name")
		}
		return (&agentv1.RequestCertRequest{Ask: j.GetAsk().GetAsk()}).Validate()
	case *Job_Bind:
		b := j.GetBind()
		if !readauth.ValidTenant(b.GetTenant()) {
			return errors.New("tenant is not a lowercase UUID")
		}
		if b.GetTenant() == VendorTenant {
			return errors.New("tenant is the vendor tenant, which has no hosted CA of its own")
		}
		if n := len(b.GetNonce()); n != NonceLen {
			return fmt.Errorf("nonce is %d bytes, and a bind job's is %d", n, NonceLen)
		}
		return policydoc.CheckAnchor(policydoc.Anchor{Keys: b.GetAdminKeys(), Threshold: int(b.GetThreshold())})
	case nil:
		return errors.New("job has no work")
	default:
		return fmt.Errorf("unknown work %T", w)
	}
}

// Validate refuses a lease_id that [ownerv1.CheckID] refuses, a key that is not a hash, a result that is unset or fails
// its own check, a cert that names no policy, a binding that names one, and a policy that [checkPolicy] refuses. Which
// kind of result a job takes is the coordinator's to check, because only it holds the job.
func (x *PostResultRequest) Validate() error {
	if err := ownerv1.CheckID(x.GetLeaseId()); err != nil {
		return fmt.Errorf("lease_id: %w", err)
	}
	key := x.GetKey()
	if err := ownerv1.CheckHash("key", &key); err != nil {
		return err
	}
	if err := x.checkResult(); err != nil {
		return err
	}
	switch x.GetResult().(type) {
	case *PostResultRequest_Cert:
		if x.PolicyVersion == nil {
			return errors.New("a cert result sets policy_version and policy_hash")
		}
	case *PostResultRequest_Binding:
		if x.PolicyVersion != nil {
			return errors.New("a binding result sets no policy_version and policy_hash")
		}
	}
	return checkPolicy(x.PolicyVersion, x.PolicyHash)
}

// postRefusals are the only refusals that the CA runs a check for.
var postRefusals = map[ownerv1.Refusal]bool{
	ownerv1.Refusal_REFUSAL_EXPIRED:       true,
	ownerv1.Refusal_REFUSAL_RELEASED:      true,
	ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY: true,
	ownerv1.Refusal_REFUSAL_SCOPE:         true,
	ownerv1.Refusal_REFUSAL_INVALID:       true,
	ownerv1.Refusal_REFUSAL_WINDOW:        true,
	ownerv1.Refusal_REFUSAL_REVOKED:       true,
}

// checkResult tells an unset result from a cert that is set and empty by the type of the oneof's wrapper.
func (x *PostResultRequest) checkResult() error {
	switch r := x.GetResult().(type) {
	case *PostResultRequest_Cert:
		return ownerv1.CheckCert("cert", x.GetCert())
	case *PostResultRequest_Refusal:
		if !postRefusals[x.GetRefusal()] {
			return fmt.Errorf("refusal is %d, which the CA's table does not hold", x.GetRefusal())
		}
		return nil
	case *PostResultRequest_Binding:
		return checkBinding(x.GetBinding())
	case nil:
		return errors.New("result is unset")
	default:
		return fmt.Errorf("unknown result %T", r)
	}
}

// checkBinding refuses a binding that [commonv1.ValidateEntry] refuses with a limit of [MaxBindingDoc], and one with
// other than [bindingSigs] signatures. It does not verify them, which only the client can, under keys that it holds.
func checkBinding(b *commonv1.Entry) error {
	if err := commonv1.ValidateEntry(b, MaxBindingDoc); err != nil {
		return err
	}
	if n := len(b.GetSigs()); n != bindingSigs {
		return fmt.Errorf("binding has %d signatures, and a binding has %d, the new routine_ca key's and the vendor relay key's", n, bindingSigs)
	}
	return nil
}

func (*PostResultResponse) Validate() error { return nil }

func (x *CAServiceGetPolicyRequest) Validate() error {
	return (&agentv1.AgentServiceGetPolicyRequest{Version: x.Version, IfNot: x.IfNot}).Validate()
}

func (x *CAServiceGetPolicyResponse) Validate() error {
	return (&agentv1.AgentServiceGetPolicyResponse{Policy: x.Policy}).Validate()
}

func (x *GetRecordsRequest) Validate() error { return ownerv1.CheckHash("after", x.After) }

func (x *GetRecordsResponse) Validate() error { return commonv1.ValidateRecordPage(x.GetEntries()) }

// checkPolicy refuses a version and a hash of a policy head that are not set together, a version outside 1 to 2^53-1,
// and a hash that is not sha256: and 64 lowercase hex characters. Both absent passes, which only the vendor tenant and a
// bind job's result send.
func checkPolicy(version *uint64, hash *string) error {
	if (version == nil) != (hash == nil) {
		return errors.New("policy_version and policy_hash are set together")
	}
	if version == nil {
		return nil
	}
	if err := ownerv1.CheckTime("policy_version", *version); err != nil {
		return err
	}
	return ownerv1.CheckHash("policy_hash", hash)
}
