package coordinator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect/v2"

	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var (
	// ErrAgentPolicyExpired is the service's refusal of an agent of the stored policy head when that head has expired, so it
	// is the owner's policy that has lapsed and not this agent's key that is wrong.
	ErrAgentPolicyExpired = errors.New("coordinator: the owner's policy has expired, so the coordination service admits no agent until the owner publishes a new one")
	// ErrNotAnAgentYet is the service's refusal of a token whose key is no agent of the stored policy head. An agent sees it
	// before its owner's publish holds it and after a revocation, so it says not approved, not broken.
	ErrNotAnAgentYet = errors.New("coordinator: the stored policy of the owner holds no agent with this key")
	// ErrNoSuchRequest is the service's `not_found` for a request ID that it does not store for this agent. It answers so for
	// another agent's request as well, so it says nothing of whose it is.
	ErrNoSuchRequest = errors.New("coordinator: the service holds no request of this agent with that ID")
	// ErrCertPending is a RequestCert that ended with no result. The same bytes may be sent again for as long as the service
	// keeps the job.
	ErrCertPending = errors.New("coordinator: the CA has not answered the ask yet")
	// ErrCARefused is the service's `permission_denied` for a RequestCert that is not a lapsed head: the CA's refusal of the
	// ask, or the service's cap of agents' calls. No caller decides from the service's message but for the 1 word of
	// [ErrCAReleased].
	ErrCARefused = errors.New("coordinator: the CA refused the ask")
	// ErrCAReleased is an [ErrCARefused] whose message names `Released`, which the hosted CA posts for a tenant whose stored head
	// does not name its current key. It tells a caller what to advise, and is otherwise the same refusal.
	ErrCAReleased = fmt.Errorf("%w: the CA answered Released", ErrCARefused)
)

// The words that a `permission_denied` carries: of the lapsed head, which RequestCert's cap and the CA's other refusals do not
// name, and of the hosted CA's `Released`.
const (
	expiredName  = "Expired"
	releasedName = "Released"
)

func deniedNaming(err error, word string) bool {
	var e *connect.Error
	return errors.As(err, &e) && e.Code() == connect.CodePermissionDenied && strings.Contains(e.Message(), word)
}

// AgentGetPolicy returns the policy entry that s stores as version of tenant's chain, read as an agent, and ok false when it
// stores none; the caller verifies the entry before it trusts it. The token refusals for the agent's standing are
// [ErrAgentPolicyExpired] and [ErrNotAnAgentYet].
func AgentGetPolicy(ctx context.Context, s *svc.Service, tenant string, sign Signer, version uint64) (entry *commonv1.Entry, ok bool, err error) {
	resp, err := callOn(ctx, s, tenant, readauth.Header, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.GetPolicy, &agentv1.AgentServiceGetPolicyRequest{Version: &version})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case connect.CodeOf(err) == connect.CodePermissionDenied:
		return nil, false, fmt.Errorf("%w: %w", ErrAgentPolicyExpired, err)
	case connect.CodeOf(err) == connect.CodeUnauthenticated:
		return nil, false, fmt.Errorf("%w: %w", ErrNotAnAgentYet, err)
	case err != nil:
		return nil, false, err
	case resp.GetPolicy() == nil:
		return nil, false, fmt.Errorf("coordinator: the answer for policy version %d holds no policy", version)
	}
	return resp.GetPolicy(), true, nil
}

// AgentCreateRequest sends signed, the agent's request document and its signature, to s as an agent of tenant. A refusal of
// the document is in the response and not in the error, and the error is [ErrNotAnAgentYet] or [ErrAgentPolicyExpired] when
// the token is refused for the agent's standing.
func AgentCreateRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, signed *commonv1.Signed) (*agentv1.CreateRequestResponse, error) {
	resp, err := callOn(ctx, s, tenant, readauth.CallHeader, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.CreateRequest, &agentv1.CreateRequestRequest{Request: signed})
	return resp, agentStanding(err)
}

// AgentWaitRequest returns the agent's own request id, held by the service for up to 25 seconds while its state is was, or at
// once when was is nil. The caller decides nothing from it until it has verified the certificate. The errors are as for
// [AgentCreateRequest], and [ErrNoSuchRequest] when the service holds no such request of this agent.
func AgentWaitRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, was *ownerv1.RequestState) (*ownerv1.AccessRequest, error) {
	resp, err := callOn(ctx, s, tenant, readauth.Header, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.WaitRequest, &agentv1.WaitRequestRequest{Id: id, StateWas: was})
	if connect.CodeOf(err) == connect.CodeNotFound {
		return nil, fmt.Errorf("%w: %w", ErrNoSuchRequest, err)
	}
	if err = agentStanding(err); err != nil {
		return nil, err
	}
	return resp.GetRequest(), nil
}

// agentStanding wraps the 2 answers of an AgentService call that say the agent's standing, keeping the code for
// [connect.CodeOf]. A `permission_denied` is a lapsed head only when it names `Expired`, since RequestCert's cap and the CA's
// refusals answer `permission_denied` too.
func agentStanding(err error) error {
	var e *connect.Error
	switch {
	case !errors.As(err, &e):
	case e.Code() == connect.CodeUnauthenticated:
		return fmt.Errorf("%w: %w", ErrNotAnAgentYet, err)
	case deniedNaming(err, expiredName):
		return fmt.Errorf("%w: %w", ErrAgentPolicyExpired, err)
	}
	return err
}

// AgentRequestCert sends ask to s as an agent of tenant and returns the certificate that the routine CA issued for it. The service holds the call for up to 25
// seconds, so a caller's deadline must be above that. [ErrCertPending] is sent again with the same bytes, [ErrCARefused] is the CA's refusal or a cap, an
// [ErrCAReleased] when it names `Released`, and [ErrNotAnAgentYet] and [ErrAgentPolicyExpired] are the token rules.
func AgentRequestCert(ctx context.Context, s *svc.Service, tenant string, sign Signer, ask *commonv1.Signed) ([]byte, error) {
	resp, err := callOn(ctx, s, tenant, readauth.CallHeader, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.RequestCert, &agentv1.RequestCertRequest{Ask: ask})
	if err != nil {
		return nil, certAnswer(err)
	}
	// [NewClient] refuses a response that is not exactly 1 certificate, so the 1 certificate is certain at the index.
	certs := resp.GetCerts()
	if len(certs) != 1 {
		return nil, fmt.Errorf("coordinator: the answer to the ask holds %d certificates, and an ask names 1", len(certs))
	}
	return certs[0], nil
}

func certAnswer(err error) error {
	err = agentStanding(err)
	switch {
	case errors.Is(err, ErrNotAnAgentYet), errors.Is(err, ErrAgentPolicyExpired):
		return err
	case deniedNaming(err, releasedName):
		return fmt.Errorf("%w: %w", ErrCAReleased, err)
	case connect.CodeOf(err) == connect.CodePermissionDenied:
		return fmt.Errorf("%w: %w", ErrCARefused, err)
	case NoReply(err):
		return fmt.Errorf("%w: %w", ErrCertPending, err)
	}
	return err
}

// JoinInvite sends join, a join document with its 2 signatures, to the AgentService of s as the machine that holds the
// invite key, whose token picks the invite. The caller reads the verdict with [GetInvite] when the service refuses the join
// or the token.
func JoinInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, join *commonv1.Entry) (*agentv1.JoinInviteResponse, error) {
	return callOn(ctx, s, tenant, readauth.CallHeader, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.JoinInvite, &agentv1.JoinInviteRequest{Join: join})
}

// ProveInvite sends proof, the new device's 32-byte proof of the role swap, as the machine that holds the invite key. The first
// proof of a run stands, the same bytes again are a duplicate, and other bytes or an invite that no longer waits for a proof
// are refused.
func ProveInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer, proof []byte) (*agentv1.ProveInviteResponse, error) {
	return callOn(ctx, s, tenant, readauth.CallHeader, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.ProveInvite, &agentv1.ProveInviteRequest{Proof: proof})
}

// GetInvite returns the state that the AgentService of s gives the invite of the key that signed the token. The service
// answers until the invite expires, and after that the token is refused, for which [Unauthenticated] holds.
func GetInvite(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*agentv1.GetInviteResponse, error) {
	return callOn(ctx, s, tenant, readauth.Header, sign, agentv1connect.NewAgentServiceClient,
		agentv1connect.AgentServiceClient.GetInvite, &agentv1.GetInviteRequest{})
}

// NoReply reports whether err is a call that the service did not answer in time or at all, which a caller may send again
// with the same bytes.
func NoReply(err error) bool {
	c := connect.CodeOf(err)
	return err != nil && (c == connect.CodeUnavailable || c == connect.CodeDeadlineExceeded)
}

// Refused reports whether err is the service's answer that it will not take the call as it stands, so a caller that polls
// stops on it. [Unauthenticated] and codes of a service that may recover, an internal error included, are not here.
func Refused(err error) bool {
	return err != nil && slices.Contains([]connect.Code{
		connect.CodePermissionDenied, connect.CodeInvalidArgument, connect.CodeNotFound, connect.CodeAlreadyExists,
		connect.CodeFailedPrecondition, connect.CodeOutOfRange, connect.CodeUnimplemented,
	}, connect.CodeOf(err))
}
