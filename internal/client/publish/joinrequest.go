package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// RequestWaitReveal is the waiting_for of a join request's run that waits for the new device's reveal.
const RequestWaitReveal = "reveal"

// ErrOtherDevice is a join request whose `label` is not the LABEL that the owner typed, refused before the run keeps,
// answers or asks anything, so the device that a match publishes always has the owner's label.
var ErrOtherDevice = errors.New("the join request names another device than the one you typed, so nothing was answered or asked")

// RequestEndBlocked is the end of a run that the owner's "I didn't do this" ended: the request is gone and the sign-in identity
// that made it is blocked.
const RequestEndBlocked = "blocked"

// RequestArgs is what `device approve LABEL --request-id ID --json` is asked. It holds at most 1 of the owner's answers: the
// typed code, from stdin or from the absolute path CodeFile, the Reject, or NotMe, which is the Reject and a block of the
// identity.
type RequestArgs struct {
	Label     string
	RequestID string
	Wait      time.Duration
	CodeStdin bool
	CodeFile  string
	Reject    bool
	NotMe     bool

	askCode func()
}

func (a RequestArgs) hasCode() bool { return a.CodeStdin || a.CodeFile != "" }

// RequestResult is where a run of a join request stopped, which cmdtab prints as the document. Exactly 1 of Waiting and End
// is set, and Confirm is set only on the end [DeviceEndJoined], which only a match reaches.
type RequestResult struct {
	Label      string
	Request    PendingRequest
	CodeResult string
	TriesLeft  int
	Waiting    string
	End        string
	Confirm    *join.Confirmation
	Refusal    error
}

// RequestApproval is the run of 1 join request on this device. It is not an [Approval]'s flow, but it shares the count
// ([countInput]) and the publish ([Publisher.publishMatched]) with it.
type RequestApproval struct {
	a      *Approval
	req    *join.Request
	stored *ownerv1.StoredJoinRequest
	shown  PendingRequest
}

// ApproveJoinRequest runs [Publisher.ApproveRequest] and then [RequestApproval.Run] for args, for a program, so nothing is
// said on Admin.Out and nothing is asked at a terminal.
func (p Publisher) ApproveJoinRequest(ctx context.Context, args RequestArgs) (RequestResult, error) {
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	return p.approveJoinRequest(ctx, args)
}

func (p Publisher) approveJoinRequest(ctx context.Context, args RequestArgs) (RequestResult, error) {
	// A Reject and a NotMe act on the service's request, which a kept request is not.
	r, err := p.ApproveRequest(ctx, args.Label, args.RequestID, !args.Reject && !args.NotMe)
	if err != nil {
		return RequestResult{}, err
	}
	return r.Run(ctx, args)
}

// ApproveRequest reads the join request requestID and verifies it for this device's tenant: another tenant's is
// [bundle.ErrScope], and one whose `label` is not label is [ErrOtherDevice]. Each refusal comes before anything is kept,
// answered or asked. fromKept lets a request that the service no longer holds be read from the one this device kept, which
// only the run that approves may do.
func (p Publisher) ApproveRequest(ctx context.Context, label, requestID string, fromKept bool) (*RequestApproval, error) {
	if !names.ValidAccount(label) {
		return nil, &UsageError{fmt.Errorf("%s is not an account name, which a device label is", canon.Quote([]byte(label)))}
	}
	if ownerv1.CheckID(requestID) != nil {
		return nil, &UsageError{errors.New("--request-id takes the request_id of a request that device pending listed, 32 lower-case hexadecimal digits")}
	}
	a := &Approval{p: p, rules: deviceRules}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	stored, err := a.readJoinRequest(ctx, requestID, fromKept)
	if err != nil {
		return nil, err
	}
	req, err := join.VerifyRequest(ctx, a.v, a.sess.tenant, stored)
	if err != nil {
		return nil, fmt.Errorf("the join request does not verify, so nothing was answered or asked: %w", err)
	}
	got := req.Decoded()
	switch {
	case got.RequestID != requestID:
		return nil, errors.New("the coordination service served another join request than the one asked for, so nothing was answered or asked")
	case got.Label != label:
		return nil, fmt.Errorf("%w: it asks to add a device called %s. Approve it as tilism device approve %s, or reject it", ErrOtherDevice, got.Label, got.Label)
	}
	identity, err := pendingIdentity(stored)
	if err != nil {
		return nil, err
	}
	return &RequestApproval{a: a, req: req, stored: stored, shown: pendingRequestOf(got, a.head, identity)}, nil
}

// readJoinRequest answers a not_found from the request that this device kept when it published the request's device
// ([join.Pins.KeptRequest]), and from nothing else. Any other failure of the service, a request that nothing kept, and a
// read that is not fromKept are the errors that a first run gets.
func (a *Approval) readJoinRequest(ctx context.Context, requestID string, fromKept bool) (*ownerv1.StoredJoinRequest, error) {
	stored, err := coordinator.GetJoinRequest(ctx, a.sess.service, a.sess.tenant, a.sess.read, requestID)
	switch {
	case err == nil:
		return stored, nil
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedReadToken("the read of the join request", "Nothing was answered", err)
	case fromKept && coordinator.NotFound(err):
		pins, perr := join.OpenRequestPins(a.paths.Owner, a.p.Admin.Now())
		if perr != nil {
			return nil, perr
		}
		kept, kerr := pins.KeptRequest(requestID)
		if kerr != nil {
			return nil, kerr
		}
		if kept != nil {
			return kept, nil
		}
	}
	return nil, fmt.Errorf("the join request could not be read, so nothing was answered: %w", err)
}

// Run is steps 2 to 9 of the approver's steps for args, in their order, or the Reject or the NotMe. Steps 2 to 5 refuse before
// anything is answered, and step 6 keeps E before it posts it, so a rerun posts the same E. A rerun takes each step's own
// earlier result, so it goes on where the last run stopped.
func (r *RequestApproval) Run(ctx context.Context, args RequestArgs) (RequestResult, error) {
	switch {
	case args.Reject:
		return r.reject(ctx)
	case args.NotMe:
		return r.notMe(ctx)
	}
	now := r.a.p.Admin.Now()
	pins, err := join.OpenRequestPins(r.a.paths.Owner, now)
	if err != nil {
		return RequestResult{}, err
	}
	if err := r.req.Pin(pins); err != nil {
		return RequestResult{}, fmt.Errorf("%w, so nothing was answered or asked. Reject it, and the new device signs in again", err)
	}
	if res, shown, err := r.again(pins); err != nil || shown {
		return res, err
	}
	if err := r.req.CheckWindow(now); err != nil {
		return RequestResult{}, fmt.Errorf("%w, so nothing was answered or asked. Check this device's clock, and the new device signs in again", err)
	}
	if err := checkRequestHead(r.a.head, r.req.Decoded()); err != nil {
		return RequestResult{}, fmt.Errorf("%w, so nothing was answered or asked. Approve it on a device that follows the newest policy, or the new device signs in again", err)
	}
	if err := checkJoinRequest(r.a.head, r.req.Decoded()); err != nil {
		return RequestResult{}, err
	}
	answer, err := pins.Answer(r.req.ID(), rand.Reader)
	defer clear(answer)
	if err != nil {
		return RequestResult{}, err
	}
	switch elsewhere, err := r.answer(ctx, answer); {
	case err != nil:
		return RequestResult{}, err
	case elsewhere:
		res := r.result()
		res.End, res.Refusal = DeviceEndApproveElsewhere, errors.New("another of your devices answered this join request first, so approve it there")
		return res, nil
	}
	nonce, end, err := r.awaitReveal(ctx, earliest(now.Add(args.Wait), r.req.End()))
	defer clear(nonce)
	switch {
	case err != nil:
		return RequestResult{}, err
	case end != "":
		res := r.result()
		res.End = end
		return res, nil
	case nonce == nil:
		res := r.result()
		res.Waiting = RequestWaitReveal
		return res, nil
	}
	expected, err := r.req.Expect(nonce, answer, r.a.head.Hash())
	defer expected.Forget()
	if err != nil {
		return RequestResult{}, r.cancelAfter(ctx, fmt.Errorf("the new device's reveal could not be held to its request: %w", err))
	}
	return r.takeCode(ctx, args, pins, expected, nonce)
}

// again shows the same confirmation code, with the end [DeviceEndJoined], for a request whose device this device published, and
// answers, asks and signs nothing. A device that the head does not hold, such as one a revoke removed, or a request that nothing
// kept or that [join.ConfirmLife] has passed, is not shown, so the run goes on.
func (r *RequestApproval) again(pins *join.Pins) (res RequestResult, shown bool, err error) {
	if !r.published() {
		return RequestResult{}, false, nil
	}
	confirm, err := r.req.ConfirmKept(pins)
	if err != nil {
		return RequestResult{}, false, fmt.Errorf("the confirmation code of the published device could not be made again: %w", err)
	}
	if confirm == nil {
		return RequestResult{}, false, nil
	}
	res = r.result()
	res.End, res.Confirm = DeviceEndJoined, confirm
	return res, true, nil
}

func (r *RequestApproval) published() bool {
	return requestDeviceHeld(r.a.head, r.req.Decoded())
}

// requestDeviceHeld is how every path tells a request whose device this device published already from one that waits for the
// owner.
func requestDeviceHeld(head policydoc.Parsed, req agentdoc.JoinRequest) bool {
	return holdsDevice(head.Doc(), deviceNamed(req.Label, req.Key, req.Kind, req.ReadKey, req.SealKey))
}

// answer posts step 6's E and reports elsewhere when the request holds another device's answer. A request that holds this E
// already, a rerun's, posts nothing.
func (r *RequestApproval) answer(ctx context.Context, answer []byte) (elsewhere bool, err error) {
	if held := r.stored.GetAnswer(); len(held) > 0 {
		return !bytes.Equal(held, answer), nil
	}
	s := r.a.sess
	resp, err := coordinator.AnswerJoinRequest(ctx, s.service, s.tenant, s.call, r.req.ID(), answer)
	if err != nil {
		return false, fmt.Errorf("this device's answer to the join request could not be sent, so nothing was asked: %w", err)
	}
	if resp.GetVerdict() != ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		return false, nil
	}
	stored, err := coordinator.GetJoinRequest(ctx, s.service, s.tenant, s.read, r.req.ID())
	if err != nil {
		return false, fmt.Errorf("the coordination service refused this device's answer, and the join request could not be read again: %w", err)
	}
	if held := stored.GetAnswer(); len(held) > 0 && !bytes.Equal(held, answer) {
		return true, nil
	}
	return false, fmt.Errorf("the coordination service refused this device's answer to the join request (%s), so nothing was asked", resp.GetRefusal())
}

// awaitReveal polls for the new device's reveal at most once a second until this device's clock reaches until. A request
// without the bytes that step 2 pinned cancels the run ([join.ErrStale]), and the end is `cancelled` or `expired` when the
// request ended with no reveal.
func (r *RequestApproval) awaitReveal(ctx context.Context, until time.Time) (reveal []byte, end string, err error) {
	s, stored := r.a.sess, r.stored
	for {
		if n := stored.GetReveal(); len(n) > 0 {
			if err := r.req.CheckSame(stored); err != nil {
				return nil, "", r.cancelAfter(ctx, err)
			}
			return bytes.Clone(n), "", nil
		}
		switch stored.GetState() {
		case ownerv1.JoinRequestState_JOIN_REQUEST_STATE_CANCELLED:
			return nil, DeviceEndCancelled, nil
		case ownerv1.JoinRequestState_JOIN_REQUEST_STATE_EXPIRED:
			return nil, DeviceEndExpired, nil
		case ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN, ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED,
			ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED:
		case ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED, ownerv1.JoinRequestState_JOIN_REQUEST_STATE_UNSPECIFIED:
			return nil, "", fmt.Errorf("the coordination service says that the join request is %s with no reveal, so nothing was asked", stored.GetState())
		}
		started := r.a.p.Admin.Now()
		if !started.Before(until) {
			return nil, "", nil
		}
		if err := pause(ctx, waitGap); err != nil {
			return nil, "", err
		}
		if stored, err = coordinator.GetJoinRequest(ctx, s.service, s.tenant, s.read, r.req.ID()); err != nil {
			return nil, "", fmt.Errorf("the join request could not be read while this device waited for the new device's reveal: %w", err)
		}
	}
}

// takeCode counts the typed code through the run's 1 count ([countInput]) and publishes on a match. A typo counts for
// nothing, a code that differs is 1 more miss, and the 3rd cancels the run with MISMATCH and ends `mismatch`.
func (r *RequestApproval) takeCode(ctx context.Context, args RequestArgs, pins *join.Pins, expected *join.Expected, nonce []byte) (RequestResult, error) {
	if !args.hasCode() {
		return r.waitsForCode(pins, "")
	}
	if args.CodeStdin && args.askCode != nil {
		args.askCode()
	}
	typed, err := localstate.ReadOwnerInput(r.a.p.Admin.In, args.CodeStdin, args.CodeFile, "the code that was typed", "nothing was approved", localstate.ReadCodeInput)
	defer clear(typed)
	if err != nil {
		return RequestResult{}, err
	}
	m, err := expected.Match(typed, r.a.p.Admin.Now())
	open := func() (*join.Pins, error) { return join.OpenRequestPins(r.a.paths.Owner, r.a.p.Admin.Now()) }
	m, err = countInput(ctx, m, err, open, r.req.ID(), r.cancelAfter)
	var miss *MismatchError
	switch {
	case errors.Is(err, agentdoc.ErrTypo):
		return r.waitsForCode(pins, DeviceCodeTypo)
	case errors.As(err, &miss):
		return r.waitsForCode(pins, DeviceCodeDiffers)
	case errors.Is(err, join.ErrExpired):
		res := r.result()
		res.End = DeviceEndExpired
		return res, nil
	case errors.Is(err, join.ErrMismatch):
		res := r.result()
		res.End, res.Refusal = DeviceEndMismatch, err
		return res, nil
	case err != nil:
		return RequestResult{}, err
	}
	return r.approve(ctx, m, expected, pins, nonce)
}

// approve keeps what the confirmation code is computed from ([join.Request.Keep]) before the publish, so that a stop between
// them still leaves the code to show again.
func (r *RequestApproval) approve(ctx context.Context, m join.Matched, expected *join.Expected, pins *join.Pins, nonce []byte) (RequestResult, error) {
	if err := r.req.Keep(pins, m, r.stored, nonce); err != nil {
		return RequestResult{}, fmt.Errorf("the request could not be kept to show its confirmation code again, so nothing was published: %w", err)
	}
	if _, err := r.PublishDevice(ctx, m); err != nil {
		return RequestResult{}, err
	}
	confirm, err := expected.Confirm(m)
	if err != nil {
		return RequestResult{}, err
	}
	res := r.result()
	res.End, res.Confirm = DeviceEndJoined, &confirm
	return res, nil
}

// PublishDevice publishes the device of m over the head that the code was bound to. A match of another flow, or of another
// request, is [errNotThisMatch], and nothing is signed.
func (r *RequestApproval) PublishDevice(ctx context.Context, m join.Matched) (DevicePublished, error) {
	if m.Flow() != agentdoc.FlowDeviceSignin || m.RequestID() != r.req.ID() {
		return DevicePublished{}, errNotThisMatch
	}
	return r.a.p.publishMatched(ctx, m, r.a.head, unrecorded{})
}

// reject cancels the run at once with the reason OWNER. A request that the service says is approved already is an error,
// because only a verified head shows a device joined.
func (r *RequestApproval) reject(ctx context.Context) (RequestResult, error) {
	state, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_OWNER)
	switch {
	case err != nil:
		return RequestResult{}, fmt.Errorf("the join request could not be rejected. It ends 600 seconds after the new device made it anyway: %w", err)
	case state == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED:
		return RequestResult{}, fmt.Errorf("the coordination service says that the join request was approved already. If your policy holds the device, run tilism key revoke %s", r.req.Decoded().Label)
	}
	end := DeviceEndCancelled
	if state == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_EXPIRED {
		end = DeviceEndExpired
	}
	return r.ended(end), nil
}

// notMe is the Reject and a block of the sign-in identity that made the request, in 1 call. A request already approved, by the
// service's word or because this device's head holds its device, is refused and nothing is blocked, because only a revoke takes
// the device out.
func (r *RequestApproval) notMe(ctx context.Context) (RequestResult, error) {
	if r.stored.GetState() == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED || r.published() {
		return RequestResult{}, fmt.Errorf("the join request was approved already, so nothing was blocked. To take the device out of your policy, run tilism key revoke %s, and to block the sign-in, run tilism signin block --method %s",
			r.req.Decoded().Label, r.shown.Identity.MethodID)
	}
	s := r.a.sess
	if _, err := coordinator.BlockJoinRequestIdentity(ctx, s.service, s.tenant, s.call, r.req.ID()); err != nil {
		return RequestResult{}, blockRefusal(err, "the coordination service no longer holds this join request, so nothing was blocked. To block its sign-in anyway, run tilism signin block --method "+r.shown.Identity.MethodID)
	}
	return r.ended(RequestEndBlocked), nil
}

func (r *RequestApproval) ended(end string) RequestResult {
	res := r.result()
	res.End = end
	return res
}

// cancelAfter ends the run after cause with CancelJoinRequest and the reason MISMATCH. A cancel that fails is joined to
// cause.
func (r *RequestApproval) cancelAfter(ctx context.Context, cause error) error {
	if _, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_MISMATCH); err != nil {
		return oneLine(cause, fmt.Errorf("the join request could not be cancelled. This device approves it no more, and it ends 600 seconds after the new device made it: %w", err))
	}
	return fmt.Errorf("%w, so the join request is cancelled, and the new device signs in again", cause)
}

func (r *RequestApproval) cancel(ctx context.Context, reason ownerv1.CancelReason) (ownerv1.JoinRequestState, error) {
	s := r.a.sess
	return coordinator.CancelJoinRequest(ctx, s.service, s.tenant, s.call, r.req.ID(), reason)
}

func (r *RequestApproval) result() RequestResult {
	return RequestResult{Label: r.shown.Label, Request: r.shown}
}

func (r *RequestApproval) waitsForCode(pins *join.Pins, found string) (RequestResult, error) {
	res := r.result()
	res.Waiting, res.CodeResult = DeviceWaitCode, found
	var err error
	if res.TriesLeft, err = triesLeft(pins, r.req.ID()); err != nil {
		return RequestResult{}, err
	}
	return res, nil
}
