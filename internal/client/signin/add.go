package signin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// None of these errors names the run, the code, the verifier or a signature.
var (
	ErrUnknownProvider = errors.New("signin: the provider is not 1 of google, github, apple or passkey")
	ErrNoApple         = errors.New("signin: Apple sign-in isn't available on this coordination service yet. Nothing changed")
	ErrTooManyRuns     = errors.New("signin: your account has 16 sign-in changes under way, or 64 sign-in methods, so the coordination service started no add. Wait 10 minutes and try again, or remove a method first")
	// ErrNotFinished is a FinishMethodAdd that failed. Its code is spent whatever the answer, so it is never sent again.
	ErrNotFinished   = errors.New("signin: the coordination service didn't finish the add, and the code of its sign-in is spent, so this device doesn't ask again. Nothing was signed. Run tilism signin add again")
	ErrOtherProvider = errors.New("signin: the coordination service verified another kind of sign-in than the one you asked to add, so nothing was signed")
	ErrDeclined      = errors.New("signin: you didn't confirm the change, so nothing was signed")
)

var errNoRecord = errors.New("signin: the coordination service finished the add with no sign-in method, so nothing was signed")

const changeIDBytes = 16

const startedAdd = "This device started this add."

// run is an add that StartMethodAdd started. It holds the run's ID, which nothing prints.
type run struct {
	provider  string
	site      string
	account   keys.Account
	service   *svc.Service
	aud       string
	change    string
	verifier  string
	challenge string
	id        string
}

// Add is `tilism signin add PROVIDER`: it runs the hand-off at the verified head's console, redeems the code once, and on
// the owner's yes signs the document built from the record once with the admin key and sends it by [Apply]. A head with no
// console_url is [console.ErrNoConsole] before any call.
func (o Owner) Add(ctx context.Context, provider string) error {
	if !names.ValidMethod(provider) {
		return ErrUnknownProvider
	}
	r, err := o.start(ctx, provider, nil)
	if err != nil {
		return err
	}
	rec, err := o.redeem(ctx, r)
	if err != nil {
		return err
	}
	return o.signRecord(ctx, r, rec)
}

// Start is `tilism signin add PROVIDER --begin --json`, the first hold of [Owner.Add], which records the run in
// [localstate.SigninAddRunFile], replacing the record of an earlier begin. The address it answers ([handoff.AppURL]) holds
// only the run's ID and the challenge; the verifier and the change ID stay in the record.
func (o Owner) Start(ctx context.Context, provider, client string) (string, error) {
	if !names.ValidMethod(provider) {
		return "", ErrUnknownProvider
	}
	var page string
	_, err := o.start(ctx, provider, func(h Held, r run) error {
		var err error
		if page, err = handoff.AppURL(r.handoffInput(nil), client); err != nil {
			return err
		}
		return keepRun(h.Dir(), r)
	})
	return page, err
}

// Finish is `tilism signin add --finish --json` with code, the code of the app's browser session: it takes the newest
// begin's record, redeems code once, and builds, signs and sends the add as [Owner.Add] does. The record is gone before
// FinishMethodAdd is sent, so a run is redeemed at most once, and no record, or one that another tenant's begin made, is
// [ErrNoRun].
func (o Owner) Finish(ctx context.Context, code string) error {
	r, rec, err := o.redeemKept(ctx, code)
	if err != nil {
		return err
	}
	return o.signRecord(ctx, r, rec)
}

func (o Owner) redeemKept(ctx context.Context, code string) (run, *ownerv1.MethodRecord, error) {
	h, err := o.Hold(ctx, o.firstWait())
	if err != nil {
		return run{}, nil, err
	}
	defer h.Release()
	head, err := h.Head(ctx)
	if err != nil {
		return run{}, nil, err
	}
	if err := o.Approval.ready(h, head); err != nil {
		return run{}, nil, err
	}
	r, err := takeRun(h.Dir(), h.Account().Tenant)
	if err != nil {
		return run{}, nil, err
	}
	r.account = h.Account()
	if r.service, r.aud, err = audience(r.account); err != nil {
		return run{}, nil, err
	}
	rec, err := finishRun(ctx, h, r, code)
	return r, rec, err
}

func (o Owner) signRecord(ctx context.Context, r run, rec *ownerv1.MethodRecord) error {
	c, err := buildAdd(rec, r.provider, r.aud, r.change, o.Now())
	if err != nil {
		return err
	}
	return o.confirmAndApply(ctx, c, startedAdd, "")
}

// start is the first hold: it starts the run under the read key's call token and then calls keep, when it is not nil,
// under the same hold, so that a failure of keep leaves a run that the coordinator drops by its own life.
func (o Owner) start(ctx context.Context, provider string, keep func(Held, run) error) (run, error) {
	h, err := o.Hold(ctx, o.firstWait())
	if err != nil {
		return run{}, err
	}
	defer h.Release()
	head, err := h.Head(ctx)
	if err != nil {
		return run{}, err
	}
	r := run{provider: provider, account: h.Account()}
	if r.site, err = console.Origin(head); err != nil {
		return run{}, err
	}
	if err := o.Approval.ready(h, head); err != nil {
		return run{}, err
	}
	if r.service, r.aud, err = audience(r.account); err != nil {
		return run{}, err
	}
	if r.change, err = newChangeID(); err != nil {
		return run{}, err
	}
	if r.verifier, err = readauth.NewVerifier(); err != nil {
		return run{}, err
	}
	if r.challenge, err = readauth.S256(r.verifier); err != nil {
		return run{}, err
	}
	resp, err := coordinator.StartMethodAdd(ctx, r.service, r.account.Tenant, h.Call,
		&ownerv1.StartMethodAddRequest{Change: r.change, Provider: provider, CodeChallenge: r.challenge})
	if err != nil {
		return run{}, startRefusal(provider, err)
	}
	r.id = resp.GetRun()
	if keep != nil {
		if err := keep(h, r); err != nil {
			return run{}, err
		}
	}
	return r, nil
}

// startRefusal is what a refused StartMethodAdd tells the owner. failed_precondition on a start for apple can only be a
// service with no Apple sign-in yet, because the CLI sends only requests that pass its Validate.
func startRefusal(provider string, err error) error {
	switch code := connect.CodeOf(err); {
	case provider == names.MethodApple && code == connect.CodeFailedPrecondition:
		return ErrNoApple
	case code == connect.CodeResourceExhausted:
		return ErrTooManyRuns
	case coordinator.Unauthenticated(err):
		return coordinator.RefusedToken("the start of the add", "Nothing changed. Run tilism signin add again once that is fixed", err)
	}
	return fmt.Errorf("signin: the coordination service didn't start the add, so nothing changed: %w", err)
}

// redeem hands off r and makes its 1 FinishMethodAdd under a hold of its own. A failed redeem is [ErrNotFinished] and is
// never tried again, because the code is spent.
func (o Owner) redeem(ctx context.Context, r run) (*ownerv1.MethodRecord, error) {
	var rec *ownerv1.MethodRecord
	in := r.handoffInput(o.Open)
	in.Wait = o.Wait
	_, _ = fmt.Fprintf(o.Out, "Opening %s in your browser. Sign in there with the %s identity that you want to add.\n", r.site, providerName(r.provider))
	err := handoff.Run(ctx, in, func(ctx context.Context, got handoff.Got) error {
		h, err := o.Hold(ctx, o.holdWait())
		if err != nil {
			return err
		}
		defer h.Release()
		rec, err = finishRun(ctx, h, r, got.Code)
		return err
	})
	return rec, err
}

// finishRun is the 1 FinishMethodAdd of r with code. Any failure is [ErrNotFinished], because the code is spent whatever the
// answer, so no caller sends it again.
func finishRun(ctx context.Context, h Held, r run, code string) (*ownerv1.MethodRecord, error) {
	rec, err := coordinator.FinishMethodAdd(ctx, r.service, r.account.Tenant, h.Call,
		&ownerv1.FinishMethodAddRequest{Run: r.id, Code: code, CodeVerifier: r.verifier})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotFinished, err)
	}
	return rec, nil
}

func (r run) handoffInput(open loopback.Opener) handoff.Input {
	return handoff.Input{Console: r.site, Purpose: handoff.PurposeAdd, Tenant: r.account.Tenant, Run: r.id, Challenge: r.challenge, Open: open}
}

// buildAdd is the add document of rec, the record that FinishMethodAdd answered for an add of asked. A record of another
// provider is [ErrOtherProvider], and one that breaks the document's rules is refused by [readauth.MethodChange.Encode],
// so nothing is shown or signed for either.
func buildAdd(rec *ownerv1.MethodRecord, asked, aud, change string, now time.Time) (readauth.MethodChange, error) {
	if rec == nil {
		return readauth.MethodChange{}, errNoRecord
	}
	if rec.GetProvider() != asked {
		return readauth.MethodChange{}, ErrOtherProvider
	}
	email, _ := readauth.MethodEmail(rec.GetEmail())
	c := stamp(readauth.MethodChange{
		Aud: aud, Change: change, Op: readauth.OpAdd, Provider: rec.GetProvider(), Subject: rec.GetSubject(), Email: email,
		Login: rec.GetLogin(), Credential: rec.GetCredential(), KeyHash: rec.GetKeyHash(),
	}, now)
	if _, err := c.Encode(); err != nil {
		return readauth.MethodChange{}, fmt.Errorf("signin: the coordination service's record of the sign-in can't be signed: %w", err)
	}
	return c, nil
}

// stamp is c issued at now, with the lifetime of a call token ([readauth.Life]). It is the 1 owner of a document's times,
// so a document stamped again just before the touch is signed with the full lifetime.
func stamp(c readauth.MethodChange, now time.Time) readauth.MethodChange {
	c.Iat = now.Unix()
	c.Exp = c.Iat + int64(readauth.Life/time.Second)
	return c
}

func audience(acct keys.Account) (*svc.Service, string, error) {
	service, err := acct.Service()
	if err != nil {
		return nil, "", fmt.Errorf("signin: %w", err)
	}
	aud, err := readauth.Audience(acct.Tenant, service)
	if err != nil {
		return nil, "", fmt.Errorf("signin: %w", err)
	}
	return service, aud, nil
}

func newChangeID() (string, error) {
	var b [changeIDBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("signin: making the change ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
