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
	errNoOwnerInput        = errors.New("no input of the owner's was given")
	errSigninHeadNotServed = errors.New("your other device has not published this device yet, so its signer can't show the keys to check the confirmation code against. Run the same command again once it has")
	errSigninOtherHead     = errors.New("the coordination service served another policy than the one that this device's join request named, which only a service that lies does, so the signer was shown nothing")
	errSignerOtherConfirm  = errors.New("the signer answered a confirmation code that is not this device's own")
)

// confirm asks a signer that reads the confirmation ([signinRun.signerConfirm]), and the run then takes the signer's answer
// and never the owner's input. Only a signer that reads none, or a helper that answered `unknown command` in this run,
// leaves the run to judged.
func (r signinRun) confirm(ctx context.Context, view join.SigninView, judged error) error {
	if r.signerReads() {
		code, err := r.signerConfirm(ctx)
		switch {
		case err == nil:
			return r.confirmedBySigner(ctx, view, code)
		case errors.Is(err, errSigninHeadNotServed):
			return r.showCode(view, "", "", err)
		case errors.Is(err, signer.ErrConfirmRefused):
			return r.end(join.SigninEndRefused, err)
		case !errors.Is(err, signer.ErrReadJoinConfirmUnsupported):
			return err
		}
	}
	if errors.Is(judged, errNoOwnerInput) {
		return r.showCode(view, "", "", nil)
	}
	return r.confirmed(ctx, view, judged)
}

// afterRun is a finish past the run's end, when only step 5 is left, for a signer that reads the confirmation, until the
// request's `ts` plus [join.ConfirmWindow]. It reads no request and reveals nothing, because the service takes the request's
// key only for the run's 600 seconds. Every other finish ends `run-ended`.
func (r signinRun) afterRun(ctx context.Context) error {
	if !r.signerReads() || !r.rec.Revealed || !r.p.Admin.Now().Before(r.rec.ConfirmEnd()) {
		return r.end(join.SigninEndRunEnded, nil)
	}
	view, err := r.rec.View()
	if err != nil {
		return err
	}
	return r.confirm(ctx, view, join.ErrSigninEnded)
}

// signerReads is the 1 judge of whether the admin key's signer reads the confirmation itself: an exec helper, because a key
// file or an sk key keeps no baseline, that has not answered `unknown command`. It reads only the key's config and the
// record, so the run decides before it fetches the head or opens the key.
func (r signinRun) signerReads() bool { return r.key.Signer.IsExecHelper() && !r.rec.SignerReadsNone }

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
func (r *signinRun) signerConfirm(ctx context.Context) (string, error) {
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
	code, err := g.ReadJoinConfirm(signer.JoinConfirm{Request: r.rec.Request, Sig: r.rec.Sig, N: r.rec.N, E: r.rec.E, Head: head})
	if !errors.Is(err, signer.ErrReadJoinConfirmUnsupported) {
		return code, err
	}
	r.rec.SignerReadsNone = true
	if err := join.WriteSigninJoin(r.in.Paths.Owner, r.rec); err != nil {
		return "", err
	}
	say(r.p.Admin.Err, "tilism: %s.\n", signerKeepsNoBaseline)
	return "", err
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
