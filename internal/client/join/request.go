package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	requestRun   = 600 * time.Second
	requestAhead = 30 * time.Second
)

// RequestLife is how long after its ts a join request's run lasts on an approver: the run's 600 seconds and the 30 of
// skew.
const RequestLife = requestRun + pinSkew

// ErrStale is a join request that is not the 1 that this device answered under its request_id: other bytes under a kept
// request_id, or other bytes than the kept ones in the response that carries the reveal.
var ErrStale = errors.New("the join request is not the one that this device answered under its request_id")

// Request is a join request that [VerifyRequest] accepted for this device's tenant. Nothing in it but the key's possession
// is trusted until the codes match, and the zero value refuses every use.
type Request struct {
	raw []byte
	req agentdoc.JoinRequest
	key ssh.PublicKey
}

// VerifyRequest verifies stored's signed join request for tenant, this device's own, so a request of another tenant is
// [bundle.ErrScope]. A stored request with no signed request is refused before anything is read.
func VerifyRequest(ctx context.Context, v sigdoc.Verifier, tenant string, stored *ownerv1.StoredJoinRequest) (*Request, error) {
	signed := stored.GetRequest()
	if signed == nil {
		return nil, errors.New("join: the coordination service served a join request with no signed request")
	}
	req, err := agentdoc.VerifyJoinRequest(ctx, v, signed.GetPayload(), signed.GetSig(), tenant)
	if err != nil {
		return nil, err
	}
	key, err := req.PublicKey()
	if err != nil {
		return nil, err
	}
	return &Request{raw: bytes.Clone(signed.GetPayload()), req: req, key: key}, nil
}

func (r *Request) Decoded() agentdoc.JoinRequest { return r.req }

func (r *Request) ID() string { return r.req.RequestID }

func (r *Request) signedAt() time.Time { return time.Unix(int64(r.req.TS), 0) } //nolint:gosec // G115: DecodeJoinRequest holds ts to 2^53-1

// End is when the run ends on this device's clock, the request's ts plus 630 seconds, after which nothing of it is approved.
func (r *Request) End() time.Time { return r.signedAt().Add(RequestLife) }

// CheckWindow is step 3: the request's ts no more than 630 seconds behind now and no more than 30 seconds ahead of it, and
// [agentdoc.ErrWindow] otherwise. A ts at either bound passes.
func (r *Request) CheckWindow(now time.Time) error {
	at := r.signedAt()
	if at.After(now.Add(requestAhead)) || now.After(r.End()) {
		return fmt.Errorf("%w: the join request was signed at %s, and this device's clock reads %s", agentdoc.ErrWindow, at.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// Pin keeps the request's request_id with the SHA-256 of its bytes in pins, the store of [OpenRequestPins], to its ts plus
// 600 seconds. It returns nil when this call made the pin or the store held this request already, and [ErrStale] when the
// store holds other bytes under the request_id.
func (r *Request) Pin(pins *Pins) error {
	if pins == nil {
		return errors.New("join: a join request is pinned only in the store of OpenRequestPins")
	}
	err := pins.Pin(r.req.RequestID, r.raw, r.signedAt().Add(requestRun))
	if errors.Is(err, ErrPinned) {
		return ErrStale
	}
	return err
}

// CheckSame holds that stored, the request that the response with the reveal carries, has the bytes that this Request
// verified and pinned, and returns [ErrStale] otherwise.
func (r *Request) CheckSame(stored *ownerv1.StoredJoinRequest) error {
	if !bytes.Equal(stored.GetRequest().GetPayload(), r.raw) {
		return ErrStale
	}
	return nil
}

// Expect holds nonce, the new device's reveal N, to the request's commit, which is [agentdoc.ErrCommit] when it misses, and only then
// computes the code that the owner's input is held to and the confirmation code. A run passes its own verified head and not the request's
// field, which is only the request's claim until it is held equal; only [Request.ConfirmKept] passes that field. The caller clears nonce
// and answer.
func (r *Request) Expect(nonce, answer []byte, head string) (*Expected, error) {
	if r == nil || r.key == nil {
		return nil, ErrNoJoin
	}
	if err := r.req.CheckReveal(nonce); err != nil {
		return nil, err
	}
	code, err := agentdoc.SigninCode(r.req.Tenant, r.req.RequestID, r.key, nonce, answer, head)
	if err != nil {
		return nil, err
	}
	confirm, err := agentdoc.ConfirmCode(r.req.Tenant, r.req.RequestID, r.key, nonce, answer, head)
	if err != nil {
		return nil, err
	}
	m := Matched{
		flow: agentdoc.FlowDeviceSignin, label: r.req.Label, key: r.key, requestID: r.req.RequestID,
		deviceKeys: deviceKeys{kind: r.req.Kind, readKey: r.req.ReadKey, sealKey: r.req.SealKey},
	}
	return &Expected{code: []byte(code), confirm: []byte(confirm), end: r.End(), matched: m}, nil
}

// Confirmation is the confirmation code that the approver shows once the owner's code matched: its text, and its scan
// payload of 7 fields, of the kind `confirm`.
type Confirmation struct {
	Text    string
	Payload string
}

// Confirm is the confirmation code of the run for m, the match that [Expected.Match] answered for this run's join request.
// Only a match makes a non-zero [Matched], so no confirmation is shown before the owner's code matched. A Matched of another
// run, of an invite flow, or the zero one is [ErrNoJoin], and so is a call after [Expected.Forget].
func (e *Expected) Confirm(m Matched) (Confirmation, error) {
	switch {
	case e == nil || e.confirm == nil:
		return Confirmation{}, ErrNoJoin
	case m.flow != agentdoc.FlowDeviceSignin || m.requestID == "" || m.requestID != e.matched.requestID:
		return Confirmation{}, ErrNoJoin
	}
	return e.confirmation()
}

// confirmation is the confirmation code that e holds. [Expected.Confirm] holds it to a match, and [Request.ConfirmKept] to the
// inputs that a match kept.
func (e *Expected) confirmation() (Confirmation, error) {
	if e == nil || e.confirm == nil {
		return Confirmation{}, ErrNoJoin
	}
	payload, err := agentdoc.Payload(agentdoc.FlowDeviceSignin, e.matched.requestID, "", agentdoc.KindConfirm, string(e.confirm), nil)
	if err != nil {
		return Confirmation{}, err
	}
	return Confirmation{Text: FormatCode(string(e.confirm)), Payload: payload}, nil
}
