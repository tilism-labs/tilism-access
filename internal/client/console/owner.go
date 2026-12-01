package console

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var errNoPolicy = errors.New("console: this device follows no published policy, so your account names no Console to sign in to. Run tilism publish first")

var errNotAdminKey = errors.New("console: the key that signs for this device is not an admin key of the policy that you follow, so it can't sign you in to the Console")

const holdPoll = 50 * time.Millisecond

// Owner is `tilism console`: [Flow.Run] over the owner state of Admin. A nil Verifier means the one that
// [publish.Publisher] makes.
type Owner struct {
	Admin    keys.Admin
	Verifier sigdoc.Verifier
	Open     Opener
	Wait     time.Duration
	HoldWait time.Duration
}

// Run signs 1 browser in, opening path, holding the owner lock only while [Flow.Run] reads or writes the owner state, so that
// the app's own commands run while it waits. A lock that another command holds is [localstate.ErrBusy], and a locked read key is
// [keys.ErrReadKeyLocked], each before any question when step 1 meets it.
func (o Owner) Run(ctx context.Context, path string, p Prompter) (Result, error) {
	return Flow{Hold: o.hold, Open: o.Open, Prompt: p, Wait: o.Wait, HoldWait: o.HoldWait}.Run(ctx, path)
}

// hold takes the mode lock and then the owner lock, as every command that changes owner state does, and reads the state again
// under them, so that it signs and pins over what another command saved while the run waited. A lock that is held for all of
// wait is [localstate.ErrBusy].
func (o Owner) hold(ctx context.Context, wait time.Duration) (Held, error) {
	h, err := o.holdState(ctx, wait)
	if err != nil {
		return nil, err
	}
	held, err := o.over(ctx, h)
	if err != nil {
		_ = h.Release()
		return nil, err
	}
	return held, nil
}

// holdState tries the locks of [keys.Admin.HoldState] every [holdPoll] for at most wait, and a wait of 0 tries once. The wait's
// own end has [localstate.ErrBusy] as its cause, so that it is told from the end of ctx.
func (o Owner) holdState(ctx context.Context, wait time.Duration) (*keys.HeldState, error) {
	if wait <= 0 {
		return o.Admin.HoldState()
	}
	waiting, stop := context.WithTimeoutCause(ctx, wait, localstate.ErrBusy)
	defer stop()
	h, err := localstate.RetryBusy(waiting, holdPoll, "the owner lock", o.Admin.HoldState)
	if err != nil && errors.Is(context.Cause(waiting), localstate.ErrBusy) {
		return nil, localstate.ErrBusy
	}
	return h, err
}

func (o Owner) over(ctx context.Context, h *keys.HeldState) (*ownerHeld, error) {
	s := h.State
	if !s.Published || s.Head == nil {
		return nil, errNoPolicy
	}
	service, err := s.Service()
	if err != nil {
		return nil, err
	}
	key, err := o.Admin.OpenReadKey(ctx, h.Paths.Owner, *s)
	if err != nil {
		return nil, err
	}
	return &ownerHeld{
		StatePins: StatePins{Dir: h.Paths.Owner, State: s}, locks: h, service: service, read: key,
		follower: publish.Publisher{Admin: o.Admin, Verifier: o.Verifier}, sign: AdminTokens(o.Admin, s),
	}, nil
}

type ownerHeld struct {
	StatePins
	locks    *keys.HeldState
	service  *svc.Service
	read     *keys.ReadKey
	follower publish.Publisher
	sign     TokenMaker
}

func (h *ownerHeld) Head(ctx context.Context) (policydoc.Doc, error) {
	head, _, err := h.follower.FollowHead(ctx, h.locks.Paths, h.service, h.State, h.read.Read)
	if err != nil {
		return policydoc.Doc{}, err
	}
	return head.Doc(), nil
}

func (h *ownerHeld) Account() keys.Account {
	return keys.Account{Tenant: h.State.Tenant, URL: h.State.CoordinatorURL, Pin: h.State.CoordinatorPin}
}

func (h *ownerHeld) Sign(ctx context.Context, in TokenInput) (string, error) { return h.sign(ctx, in) }

// Release ends the hold. A lock file that can't be unlocked is closed, which ends the lock too.
func (h *ownerHeld) Release() { _ = h.locks.Release() }

// AdminTokens is the [TokenMaker] of the owner state s: it opens the signing gate over the key that signs for this
// device, so that the touch is the signer's own approval. A read key never signs here.
func AdminTokens(a keys.Admin, s *keys.State) TokenMaker {
	return func(ctx context.Context, in TokenInput) (string, error) {
		g, err := a.SigningGate(ctx, *s)
		if err != nil {
			return "", err
		}
		return signToken(g, in, a.Now())
	}
}

// signToken signs the console sign-in token for in through g, issued at now, refusing what the coordinator's parse would. A
// key that is not an admin key of in.Head is [errNotAdminKey] before anything is signed, and no error holds a byte of the
// token.
func signToken(g *gate.Gate, in TokenInput, now time.Time) (string, error) {
	key := g.PublicKey()
	if !in.Head.IsAdminKey(key) {
		return "", errNotAdminKey
	}
	service, err := in.Account.Service()
	if err != nil {
		return "", fmt.Errorf("console: %w", err)
	}
	aud, err := readauth.Audience(in.Account.Tenant, service)
	if err != nil {
		return "", fmt.Errorf("console: %w", err)
	}
	payload, err := readauth.ConsolePayload(key, aud, in.Chal, in.Path, in.Site, now)
	if err != nil {
		return "", fmt.Errorf("console: %w", err)
	}
	if err := g.Register(readauth.ConsoleNamespace, payload); err != nil {
		return "", err
	}
	sig, err := sshsig.Sign(g, readauth.ConsoleNamespace, payload)
	if err != nil {
		return "", fmt.Errorf("console: signing the sign-in: %w", err)
	}
	token, err := readauth.AssembleConsole(key, payload, sig)
	if err != nil {
		return "", fmt.Errorf("console: %w", err)
	}
	return token, nil
}
