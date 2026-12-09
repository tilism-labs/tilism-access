package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	errSignerReadsNoConfirm = errors.New("this device's signer can't show you the keys of your policy to check the confirmation code against, so the join was refused. Join this device with the Tilism Access app, or by an invite from a device that you already use")
	errSigninHeadNotServed  = errors.New("your other device has not published this device yet, so its signer can't show the keys to check the confirmation code against. Run the same command again once it has")
	errSigninOtherHead      = errors.New("the coordination service served another policy than the one that this device's join request named, which only a service that lies does, so the signer was shown nothing")
	errSignerOtherConfirm   = errors.New("the signer answered a confirmation code that is not this device's own")
)

// confirm asks the admin key's signer, which alone reads the confirmation, and the run takes its answer and never the owner's
// input. A signer that reads none, or a helper that answers `unknown command`, ends the run `refused` with
// [errSignerReadsNoConfirm] and no baseline. The code alone can't decide the head, because the coordinator can compute it for a
// run of its own.
func (r signinRun) confirm(ctx context.Context, view join.SigninView) error {
	if !r.signerReads() {
		return r.end(join.SigninEndRefused, errSignerReadsNoConfirm)
	}
	code, err := r.signerConfirm(ctx)
	switch {
	case err == nil:
		return r.confirmedBySigner(ctx, view, code)
	case errors.Is(err, errSigninHeadNotServed):
		return r.showCode(view, "", "", err)
	case errors.Is(err, signer.ErrConfirmRefused):
		return r.end(join.SigninEndRefused, err)
	case errors.Is(err, signer.ErrReadJoinConfirmUnsupported):
		return r.end(join.SigninEndRefused, errSignerReadsNoConfirm)
	}
	return err
}

// afterRun is a finish past the run's end, when only step 5 is left, for a signer that reads the confirmation, until the
// request's `ts` plus [join.ConfirmWindow]. It reads no request and reveals nothing, because the service takes the request's
// key only for the run's 600 seconds. Every other finish ends `run-ended`, and a helper that answers `unknown command` here
// ends it `refused`.
func (r signinRun) afterRun(ctx context.Context) error {
	if !r.signerReads() || !r.rec.Revealed || !r.p.Admin.Now().Before(r.rec.ConfirmEnd()) {
		return r.end(join.SigninEndRunEnded, nil)
	}
	view, err := r.rec.View()
	if err != nil {
		return err
	}
	return r.confirm(ctx, view)
}

// signerReads is the 1 judge of whether the admin key's signer may read the confirmation itself: an exec helper, because a
// key file or an sk key keeps no baseline. It reads only the key's config, so the run decides before it fetches the head or
// opens the key.
func (r signinRun) signerReads() bool { return r.key.Signer.IsExecHelper() }

// confirmedBySigner holds code, the signer's answer to `read-join-confirm`, to the run's own confirmation: a match takes
// the baseline, the end of the confirmation's window ([join.SigninJoinRecord.ConfirmEnd]) ends it `run-ended`, and any
// other answer ends it `refused` with no baseline.
func (r signinRun) confirmedBySigner(ctx context.Context, view join.SigninView, code string) error {
	conf, err := view.ConfirmReader(r.rec.ConfirmEnd())
	if err != nil {
		return err
	}
	defer conf.Forget()
	switch err := conf.Match([]byte(code), r.p.Admin.Now()); {
	case err == nil:
		return r.matched(ctx)
	case errors.Is(err, join.ErrSigninEnded):
		return r.end(join.SigninEndRunEnded, nil)
	}
	return r.end(join.SigninEndRefused, errSignerOtherConfirm)
}

// signerConfirm is the confirmation code that the admin key's signer reads from the owner on its own surface, once it has
// shown the keys of the committed head. It is called only for a signer that [signinRun.signerReads], so a helper's
// `unknown command` is the only [signer.ErrReadJoinConfirmUnsupported] that it answers.
func (r signinRun) signerConfirm(ctx context.Context) (string, error) {
	s, err := keys.Load(r.in.Paths.Owner)
	if err != nil {
		return "", err
	}
	head, err := r.committedHead(ctx, s)
	if err != nil {
		return "", err
	}
	g, err := r.p.Admin.SigningGate(ctx, s)
	if err != nil {
		return "", err
	}
	return g.ReadJoinConfirm(signer.JoinConfirm{Request: r.rec.Request, Sig: r.rec.Sig, N: r.rec.N, E: r.rec.E, Head: head})
}

// committedHead is the bytes of the policy that the record's request committed to, held to the request's version and hash. A
// read token that the service refuses is [errSigninHeadNotServed], and bytes of another hash are [errSigninOtherHead].
func (r signinRun) committedHead(ctx context.Context, s keys.State) ([]byte, error) {
	anchor, err := r.rec.Anchor()
	if err != nil {
		return nil, err
	}
	tokens, err := r.p.Admin.OpenReadKey(ctx, r.in.Paths.Owner, s)
	if err != nil {
		return nil, err
	}
	served, ok, err := fetcher(r.service, r.rec.Tenant, tokens.Read)(ctx, anchor.Version)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, errSigninHeadNotServed
	case err != nil:
		return nil, err
	case !ok:
		return nil, fmt.Errorf("the coordination service holds no policy version %d, which this device's join request named, so the signer was shown nothing", anchor.Version)
	case policydoc.Hash(served.Doc) != anchor.Hash:
		return nil, errSigninOtherHead
	}
	return served.Doc, nil
}
