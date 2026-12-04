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

// confirm asks a signer that reads the confirmation ([signinRun.signerConfirm]), and the run then takes the signer's
// answer and never the owner's input. Only a signer that reads none leaves the run to judged.
func (r signinRun) confirm(ctx context.Context, view join.SigninView, conf *join.ConfirmReader, judged error) error {
	code, err := r.signerConfirm(ctx)
	switch {
	case errors.Is(err, signer.ErrReadJoinConfirmUnsupported) && errors.Is(judged, errNoOwnerInput):
		return r.showCode(view, "", "", nil)
	case errors.Is(err, signer.ErrReadJoinConfirmUnsupported):
		return r.confirmed(ctx, view, judged)
	case errors.Is(err, errSigninHeadNotServed):
		return r.showCode(view, "", "", err)
	case errors.Is(err, signer.ErrConfirmRefused):
		return r.end(join.SigninEndRefused, err)
	case err != nil:
		return err
	}
	return r.confirmedBySigner(ctx, conf, code)
}

// confirmedBySigner holds code, the signer's answer to `read-join-confirm`, to the run's own confirmation: a match takes the
// baseline, the run's end ends it `run-ended`, and any other answer ends it `refused` with no baseline.
func (r signinRun) confirmedBySigner(ctx context.Context, conf *join.ConfirmReader, code string) error {
	switch err := conf.Match([]byte(code), r.p.Admin.Now()); {
	case err == nil:
		return r.matched(ctx)
	case errors.Is(err, join.ErrSigninEnded):
		return r.end(join.SigninEndRunEnded, nil)
	}
	return r.end(join.SigninEndRefused, errSignerOtherConfirm)
}

// signerConfirm is the confirmation code that the admin key's signer reads from the owner on its own surface, once it has
// shown the keys of the committed head. A signer that answered `unknown command` once is
// [signer.ErrReadJoinConfirmUnsupported] on every later run with no call, because the record keeps that it reads none.
func (r *signinRun) signerConfirm(ctx context.Context) (string, error) {
	if r.rec.SignerReadsNone {
		return "", signer.ErrReadJoinConfirmUnsupported
	}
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
