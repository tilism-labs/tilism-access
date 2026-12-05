package signin

import (
	"context"
	"fmt"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// confirmAndApply takes the owner's yes to c by o's [Approval], then takes a hold, reads the head again, holds the device to
// the approval, and stamps c anew and signs and sends it. A no, an empty answer and the end of input sign nothing.
func (o Owner) confirmAndApply(ctx context.Context, c readauth.MethodChange, started, ends string) error {
	if err := o.Approval.confirm(o, c, started, ends); err != nil {
		return err
	}
	h, err := o.Hold(ctx, o.holdWait())
	if err != nil {
		return err
	}
	defer h.Release()
	head, err := h.Head(ctx)
	if err != nil {
		return err
	}
	if err := o.Approval.ready(h, head); err != nil {
		return err
	}
	g, err := h.SigningGate(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(o.Out, h.Asking("the change to your sign-in methods"))
	doc, sig, err := sign(g, head, stamp(c, o.Now()))
	if err != nil {
		return err
	}
	return Apply(ctx, h, doc, sig)
}

// sign is c's document and its 1 signature through g in [readauth.SignInMethodNamespace]. A key of g that is not an admin
// key of head is [ErrNotAdminKey] before anything is signed. A signer that signs nothing, by the owner's no or its own
// failure, is [ErrNotSigned].
func sign(g *gate.Gate, head policydoc.Doc, c readauth.MethodChange) (doc, sig []byte, err error) {
	if !head.IsAdminKey(g.PublicKey()) {
		return nil, nil, ErrNotAdminKey
	}
	if doc, err = c.Encode(); err != nil {
		return nil, nil, fmt.Errorf("signin: %w", err)
	}
	if err := g.Register(readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, err
	}
	if sig, err = sshsig.Sign(g, readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNotSigned, err)
	}
	return doc, sig, nil
}

// Apply sends doc and sig, its 1 signature, by ApplyMethodChange under s's call token. A call that got no answer is sent
// once more with the same bytes while ctx is good: DUPLICATE then is success, and a Spent means that other bytes spent the
// change ID. An answer that tells nothing is [ErrUnknownOutcome].
func Apply(ctx context.Context, s Sender, doc, sig []byte) error {
	acct := s.Account()
	service, err := acct.Service()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnknownOutcome, err)
	}
	change := &commonv1.Signed{Payload: doc, Sig: sig}
	resp, err := coordinator.ApplyMethodChange(ctx, service, acct.Tenant, s.Call, change)
	if coordinator.NoReply(err) && ctx.Err() == nil {
		resp, err = coordinator.ApplyMethodChange(ctx, service, acct.Tenant, s.Call, change)
	}
	if err != nil {
		return sendFailure(err, isAdd(doc))
	}
	switch resp.GetVerdict() {
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return nil
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return refusalOf(resp.GetRefusal())
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_UNSPECIFIED:
	}
	return fmt.Errorf("%w: its verdict is %s, which this device doesn't know", ErrUnknownOutcome, resp.GetVerdict())
}

// isAdd reports whether doc reads as an add of a method. A document that doesn't read is no add, so its refusal is the
// general one.
func isAdd(doc []byte) bool {
	c, err := readauth.ParseMethodChange(doc)
	return err == nil && c.Op == readauth.OpAdd
}

// sendFailure is the stop of err, an ApplyMethodChange answered with no verdict: refusals of the call are [ErrRefused], an
// add that would make a 65th method is [ErrFull], and anything else, an unanswered resend included, is [ErrUnknownOutcome],
// because the change may have applied. Any other change answered with resource_exhausted, a rate limit, is [ErrRefused].
func sendFailure(err error, add bool) error {
	switch {
	case coordinator.Unauthenticated(err):
		return refused{coordinator.RefusedToken("the change to your sign-in methods", "Nothing changed", err)}
	case connect.CodeOf(err) == connect.CodeResourceExhausted && add:
		return ErrFull
	case coordinator.Refused(err) || connect.CodeOf(err) == connect.CodeResourceExhausted:
		return refused{fmt.Errorf("signin: the coordination service refused the change, so nothing changed: %w", err)}
	}
	return fmt.Errorf("%w: %w", ErrUnknownOutcome, err)
}
