package cmdtab

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/agentdir"
	"github.com/tilism-labs/tlmaccess/internal/client/approve"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tlmaccess/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const requestForm = "Run tlmaccess help request for its form"

// requestArgs is what `tlmaccess request ACCOUNT@HOST TTL "reason"` names. Whether each field is one that a request may hold is
// [agentdoc.DecodeRequest]'s to say, so that nothing is signed that the coordinator would refuse for its form.
type requestArgs struct {
	account, host, reason string
	ttl                   uint64
}

// parseRequestArgs reads the 3 arguments of `request` by their spelling only: the 1 `@` that splits the principal, and the
// lifetime, which is spelt as [policy.ParseSeconds] takes it.
func parseRequestArgs(args []string) (requestArgs, error) {
	if len(args) != 3 {
		return requestArgs{}, fmt.Errorf("request takes ACCOUNT@HOST, a lifetime and a reason in quotes. %s", requestForm)
	}
	account, host, ok := strings.Cut(args[0], "@")
	if !ok {
		return requestArgs{}, fmt.Errorf("%s is not ACCOUNT@HOST. %s", canon.Quote([]byte(args[0])), requestForm)
	}
	ttl, err := policy.ParseSeconds(args[1])
	if err != nil {
		return requestArgs{}, fmt.Errorf("the lifetime %w. %s", err, requestForm)
	}
	return requestArgs{account: account, host: host, ttl: ttl, reason: args[2]}, nil
}

type signedRequest struct {
	id      string
	kept    agentdir.KeptRequest
	service *svc.Service
	tenant  string
	key     *keys.AgentKey
}

// requestHandler signs the request and keeps it on this machine before it sends it, so that a failed send leaves the signed
// bytes for `wait` to send again. The locks are released before the send, which can take as long as the service does not
// answer.
func requestHandler(ctx context.Context, c *Call) error {
	args, err := parseRequestArgs(c.Args)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return err
	}
	s, err := signRequest(ctx, c.adminFor(), paths, args)
	if err != nil {
		return err
	}
	resp, err := coordinator.AgentCreateRequest(ctx, s.service, s.tenant, s.key.Call, &commonv1.Signed{Payload: s.kept.Payload, Sig: s.kept.Sig})
	kind, err := sendAnswer(s.id, resp, err)
	rid := approve.FormatID(s.id)
	switch kind {
	case answerTaken:
		say(c.Stdout, "%s\n", rid)
		return &ExitError{ExitWaiting, fmt.Errorf("your owner approves it on their device with tlmaccess approve %s. Then run tlmaccess wait %s", rid, rid)}
	case answerRefused:
		// No ID was shown, so nothing can send this request again, and a record that stays holds 1 of the 32 slots for [agentdir.KeptLife],
		// which 32 refused tries would turn into "too many kept" in place of the refusal.
		return errors.Join(err, dropKept(paths, s.id))
	case answerNotSent:
	}
	return err
}

func dropKept(paths localstate.Paths, id string) error {
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return err
	}
	defer func() { _ = al.Release() }()
	return agentdir.DropRequest(paths.Agent, id)
}

// signRequest signs and keeps the request under the mode lock and the agent lock, which it releases when it returns. Every
// refusal that needs no key comes before the key is opened, so that a request that can't be made costs no passphrase.
func signRequest(ctx context.Context, admin keys.Admin, paths localstate.Paths, args requestArgs) (signedRequest, error) {
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return signedRequest{}, err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return signedRequest{}, err
	}
	defer func() { _ = al.Release() }()

	rec, err := agentdir.Load(paths.Agent)
	if err != nil {
		return signedRequest{}, err
	}
	if !rec.SetUp() {
		return signedRequest{}, agentdir.ErrAgentNotSetUp
	}
	service, err := rec.CoordinatorService()
	if err != nil {
		return signedRequest{}, fmt.Errorf("the coordination service that agent.json names is not one this Tilism Access can call: %w", err)
	}
	id, err := newRequestID()
	if err != nil {
		return signedRequest{}, err
	}
	// This document is only held to the format, so that a refusal costs no passphrase. The signed one is made after the key
	// is open, because a passphrase prompt open for over 300 seconds would age the request past the service's window.
	if _, err := requestDocument(args, rec, id, admin.Now()); err != nil {
		return signedRequest{}, &ExitError{ExitUsage, err}
	}
	var (
		key  *keys.AgentKey
		kept agentdir.KeptRequest
	)
	// The directory makes room before it asks for the signature, so that a full directory costs no passphrase.
	err = agentdir.KeepRequest(paths.Agent, id, admin.Now(), func() (agentdir.KeptRequest, error) {
		opened, err := agentdir.Open(ctx, admin, paths.Agent)
		if err != nil {
			return agentdir.KeptRequest{}, err
		}
		raw, err := requestDocument(args, rec, id, admin.Now())
		if err != nil {
			return agentdir.KeptRequest{}, err
		}
		sig, err := sshsig.Sign(opened, agentdoc.NamespaceRequest, raw)
		if err != nil {
			return agentdir.KeptRequest{}, fmt.Errorf("signing the request: %w", err)
		}
		key, kept = opened, agentdir.KeptRequest{Payload: raw, Sig: sig}
		return kept, nil
	})
	if err != nil {
		return signedRequest{}, err
	}
	return signedRequest{id: id, kept: kept, service: service, tenant: rec.Tenant, key: key}, nil
}

// requestDocument is the canonical request bytes, held to the format by [agentdoc.DecodeRequest], the 1 owner of the request's
// grammar. A refusal names the field, and the reason goes into the document and into no error.
func requestDocument(args requestArgs, rec agentdir.Record, id string, now time.Time) ([]byte, error) {
	raw, err := canon.Encode(&agentdoc.Request{
		Account: args.account, Agent: rec.Name, Host: args.host, ID: id, Reason: args.reason, Tenant: rec.Tenant,
		TS: uint64(now.Unix()), TTL: args.ttl, //nolint:gosec // G115: a clock before 1970 is outside the window that the service holds
	})
	if err != nil {
		return nil, fmt.Errorf("the request can't be written down: %w", err)
	}
	if _, err := agentdoc.DecodeRequest(raw); err != nil {
		return nil, fmt.Errorf("this is not a request that the coordination service takes: %w. %s", err, requestForm)
	}
	return raw, nil
}

func newRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("no randomness for a request ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

var refusalAdvice = map[ownerv1.Refusal]string{
	ownerv1.Refusal_REFUSAL_CAP:    "your owner has 10 of your requests waiting already. Wait for them to be decided or to expire after 15 minutes, then ask again",
	ownerv1.Refusal_REFUSAL_WINDOW: "the coordination service says this machine's clock is wrong (more than 30 seconds ahead or 300 behind). Fix the clock and ask again",
	ownerv1.Refusal_REFUSAL_SCOPE:  "the coordination service says this request names another tenant or agent than this key's. Run tlmaccess init agent again",
}

type answerKind int

const (
	answerTaken answerKind = iota
	answerNotSent
	answerRefused
)

// standing is the line for the service's refusal of this agent's token, or nil for any other error. It is the 1 place that tells
// the agent that its owner's policy does not list it, or has lapsed.
func standing(err error) error {
	switch {
	case errors.Is(err, coordinator.ErrNotAnAgentYet):
		return errors.New("your owner's policy doesn't list this agent's key: it isn't approved yet, or it was revoked. If neither is so, check this machine's clock")
	case errors.Is(err, coordinator.ErrAgentPolicyExpired):
		return errors.New("your owner's policy has expired, so no agent can ask until they publish it again")
	}
	return nil
}

// sendAnswer is the 1 place that maps the service's answer to a send of the kept request, for `request` and for `wait`. The error
// is nil for a request that the service holds, and a request that is kept and not sent says how to send it.
func sendAnswer(id string, resp *agentv1.CreateRequestResponse, err error) (answerKind, error) {
	rid := approve.FormatID(id)
	if line := standing(err); line != nil {
		return answerRefused, line
	}
	switch {
	case err != nil:
		return answerNotSent, notSent(rid, err)
	case resp.GetId() != "" && resp.GetId() != id:
		return answerNotSent, notSent(rid, errors.New("the coordination service answered for another request"))
	}
	verdict := resp.GetVerdict()
	switch verdict {
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return answerTaken, nil
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		if advice, ok := refusalAdvice[resp.GetRefusal()]; ok {
			return answerRefused, errors.New(advice)
		}
		return answerRefused, fmt.Errorf("the coordination service refused the request: %s", resp.GetRefusal())
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_UNSPECIFIED:
	}
	// An unspecified or unknown verdict never gets here, because the client refuses such a response before it returns.
	return answerNotSent, notSent(rid, fmt.Errorf("the coordination service answered with verdict %s", verdict))
}

func notSent(rid string, err error) error {
	return fmt.Errorf("request %s is signed and kept on this machine, but it was not sent: %w. Run tlmaccess wait %s to send it", rid, err, rid)
}

const (
	waitLimit = 2 * time.Minute
	// maxHolds is the most WaitRequest calls with a state to hold on that 1 run makes, each held by the service for up to 25
	// seconds. The time limit ends a run after 5 of them, and this cap ends it for a service that answers at once.
	maxHolds = 6
)

type keptRequest struct {
	kept    agentdir.KeptRequest
	req     agentdoc.Request
	service *svc.Service
	tenant  string
	key     *keys.AgentKey
}

// waitHandler sends the kept request again, holds for the owner's decision for up to 2 minutes with no lock held, and keeps an
// approved certificate only when [agentdir.Accept] has checked it against the agent's own copy of the owner's policy. The
// service's state only picks the branch.
func waitHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("wait takes the ID of 1 request, such as r-0123456789abcdef0123456789abcdef. Run tlmaccess help wait for its form")}
	}
	id, err := approve.ParseID(c.Args[0])
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return err
	}
	admin := c.adminFor()
	k, err := openKept(ctx, admin, paths, id)
	if err != nil {
		return err
	}
	rid := approve.FormatID(id)
	deadline := admin.Now().Add(waitLimit)
	resp, err := coordinator.AgentCreateRequest(ctx, k.service, k.tenant, k.key.Call, &commonv1.Signed{Payload: k.kept.Payload, Sig: k.kept.Sig})
	if err == nil && resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && resp.GetRefusal() == ownerv1.Refusal_REFUSAL_WINDOW {
		return &ExitError{ExitExpired, fmt.Errorf("request %s never reached the coordination service while it could be taken, which is 5 minutes after it was signed. Ask again with tlmaccess request", rid)}
	}
	// A refusal leaves the kept request where it is, unlike `request`: a later run can send it again once the owner approves
	// the agent or the queue drains.
	if kind, err := sendAnswer(id, resp, err); kind != answerTaken {
		return err
	}
	decided, err := awaitDecision(ctx, admin, k, id, deadline)
	if err != nil {
		return err
	}
	switch decided.GetState() {
	case ownerv1.RequestState_REQUEST_STATE_APPROVED:
		return keepApproval(ctx, c, admin, paths, k, id, decided)
	case ownerv1.RequestState_REQUEST_STATE_DENIED:
		say(c.Stdout, "Your owner denied %s: %s\n", rid, policy.Verbatim(decided.GetDeniedNote()))
		return &ExitError{ExitDenied, nil}
	case ownerv1.RequestState_REQUEST_STATE_EXPIRED:
		return &ExitError{ExitExpired, fmt.Errorf("request %s expired without an answer after 15 minutes. Ask again with tlmaccess request", rid)}
	case ownerv1.RequestState_REQUEST_STATE_PENDING, ownerv1.RequestState_REQUEST_STATE_UNSPECIFIED:
	}
	return &ExitError{ExitWaiting, fmt.Errorf("your owner hasn't decided yet. Run tlmaccess wait %s again", rid)}
}

// openKept reads the kept request id and opens the agent key, under the locks. Every refusal that needs no key comes before the
// key is opened, so that a request that this machine never made costs no passphrase.
func openKept(ctx context.Context, admin keys.Admin, paths localstate.Paths, id string) (keptRequest, error) {
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return keptRequest{}, err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return keptRequest{}, err
	}
	defer func() { _ = al.Release() }()

	rec, err := agentdir.Load(paths.Agent)
	if err != nil {
		return keptRequest{}, err
	}
	if !rec.SetUp() {
		return keptRequest{}, agentdir.ErrAgentNotSetUp
	}
	kept, err := agentdir.LoadRequest(paths.Agent, id)
	if errors.Is(err, fs.ErrNotExist) {
		return keptRequest{}, fmt.Errorf("this agent made no request %s on this machine", approve.FormatID(id))
	}
	if err != nil {
		return keptRequest{}, err
	}
	// The kept bytes are the only source of the fields that the certificate is checked against, so they are decoded again here
	// and not read from the record's own copy.
	req, err := agentdoc.DecodeRequest(kept.Payload)
	if err != nil {
		return keptRequest{}, fmt.Errorf("the kept request is not valid: %w", err)
	}
	service, err := rec.CoordinatorService()
	if err != nil {
		return keptRequest{}, fmt.Errorf("the coordination service that agent.json names is not one this Tilism Access can call: %w", err)
	}
	key, err := agentdir.Open(ctx, admin, paths.Agent)
	if err != nil {
		return keptRequest{}, err
	}
	return keptRequest{kept: kept, req: req, service: service, tenant: rec.Tenant, key: key}, nil
}

// awaitDecision asks for the request id until it is no longer pending, the deadline has passed, or [maxHolds] holds have been
// made, and returns the last answer. No lock is held here, because each hold takes as long as the service chooses.
func awaitDecision(ctx context.Context, admin keys.Admin, k keptRequest, id string, deadline time.Time) (*ownerv1.AccessRequest, error) {
	var was *ownerv1.RequestState
	var last *ownerv1.AccessRequest
	for holds := 0; ; holds++ {
		answer, cut, err := holdUntil(ctx, admin, k, id, was, deadline)
		if cut && last != nil {
			return last, nil
		}
		if err != nil {
			return nil, waitFailed(id, err)
		}
		last = answer
		state := answer.GetState()
		if state != ownerv1.RequestState_REQUEST_STATE_PENDING || holds == maxHolds || !admin.Now().Before(deadline) {
			return answer, nil
		}
		was = &state
	}
}

// holdUntil is 1 call of WaitRequest, and a call that carries a state ends at the deadline whatever the service chooses. The
// first call carries none and is bound by no deadline, because a slow send can leave none of the 2 minutes while a decision is
// there to read. cut says that the deadline ended the call.
func holdUntil(ctx context.Context, admin keys.Admin, k keptRequest, id string, was *ownerv1.RequestState, deadline time.Time) (answer *ownerv1.AccessRequest, cut bool, err error) {
	callCtx := ctx
	if was != nil {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, deadline.Sub(admin.Now()))
		defer cancel()
	}
	answer, err = coordinator.AgentWaitRequest(callCtx, k.service, k.tenant, k.key.Read, id, was)
	return answer, err != nil && ctx.Err() == nil && callCtx.Err() != nil, err
}

// waitFailed is the line for a failed call of WaitRequest. A request that the service does not hold, right after a send that
// succeeded, is named as the service's contradiction.
func waitFailed(id string, err error) error {
	rid := approve.FormatID(id)
	switch line := standing(err); {
	case line != nil:
		return line
	case errors.Is(err, coordinator.ErrNoSuchRequest):
		return fmt.Errorf("the coordination service took request %s and then said that it holds no such request: %w. Ask again with tlmaccess request", rid, err)
	}
	return fmt.Errorf("waiting for %s: %w. Run tlmaccess wait %s again", rid, err, rid)
}

// keepApproval hands an approved answer to [agentdir.Accept], which checks the certificate against the agent's own policy before
// anything is written. A certificate that the policy refuses is exit 1, one that is too old to check or has ended is exit 6, and
// a failure after the certificate was written is exit 3, since `wait` goes on from it.
func keepApproval(ctx context.Context, c *Call, admin keys.Admin, paths localstate.Paths, k keptRequest, id string, decided *ownerv1.AccessRequest) error {
	rid := approve.FormatID(id)
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("the tlmaccess program that ssh runs as ensure: %w", err)
	}
	got, err := agentdir.Accept(ctx, admin, paths, k.key, exe, agentdir.Approval{
		Kept: k.kept, Req: k.req, Payload: decided.GetRequest().GetPayload(), Cert: decided.GetCert(),
	})
	switch {
	case err == nil:
		say(c.Stdout, "Approved: ssh %s@%s works until %s.\n", got.Account, got.Host, publish.When(got.Until))
		return nil
	case errors.Is(err, agentdir.ErrLoginLeftOut):
		// The head decides this, so a rerun reaches the same error.
		return &ExitError{ExitLook, fmt.Errorf("%s was approved and its certificate is kept, but your owner's policy gives this agent no ssh login for it: %w. Ask your owner to change the policy, because running tlmaccess wait again can't help", rid, err)}
	case errors.Is(err, agentdir.ErrCertKept):
		return &ExitError{ExitLook, fmt.Errorf("%s was approved and its certificate is kept, but ssh isn't ready yet: %w. Run tlmaccess wait %s again", rid, err, rid)}
	case errors.Is(err, agentdoc.ErrWindow):
		return &ExitError{ExitExpired, fmt.Errorf("%s was approved more than 15 minutes ago, or this machine's clock is wrong, so this machine can't check the certificate any more. Ask again with tlmaccess request", rid)}
	case errors.Is(err, agentdir.ErrCertEnded):
		return &ExitError{ExitExpired, fmt.Errorf("the certificate for %s has already ended. Ask again with tlmaccess request", rid)}
	case errors.Is(err, agentdir.ErrCertRefused), errors.Is(err, agentdir.ErrOtherRequest), errors.Is(err, agentdir.ErrNoCertificate):
		return fmt.Errorf("%s was approved, but its certificate was not kept: %w", rid, err)
	case errors.Is(err, policydoc.ErrChain):
		return fmt.Errorf("%s was approved, but this machine could not bring its copy of your owner's policy up to date to check the certificate, so it was not kept: %w. Run tlmaccess wait %s again. If the same error comes back, a rerun will not mend it, because the coordination service serves a different policy at the version that this machine's join token names, or the token names an older policy than this machine has already followed. Ask your owner to check that the service serves their current policy. A new token then needs your owner to run tlmaccess agent revoke %s and then tlmaccess agent add %s, because the owner's tool refuses a name that is still in the policy. You then run tlmaccess init agent with that token", rid, err, rid, k.req.Agent, k.req.Agent)
	}
	if line := standing(err); line != nil {
		return line
	}
	return err
}
