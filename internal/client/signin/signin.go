// Package signin is the owner device's side of sign-in method changes: each change is shown, signed once by an admin key
// of the verified head in [readauth.SignInMethodNamespace], and sent by [Apply]. The browser step is the hand-off of
// internal/client/handoff, so nothing here listens or opens a browser of its own.
package signin

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// DefaultHoldWait is how long a hold waits for another command that holds the owner lock. The run's code lives 60
// seconds, so a short wait keeps a poll from ending the run.
const DefaultHoldWait = 10 * time.Second

var errNoPolicy = errors.New("signin: this device follows no published policy, so it has no key that your account trusts to change its sign-in methods. Run tilism publish first")

// Sender is what [Apply] sends a change under: the account and the read key's call token. The call token carries the
// change because the document is what counts.
type Sender interface {
	Account() keys.Account
	Call(aud, proc string, body []byte) (string, error)
}

type Held interface {
	Sender
	Read(aud, proc string, body []byte) (string, error)
	Head(ctx context.Context) (policydoc.Doc, error)
	SigningGate(ctx context.Context) (*gate.Gate, error)
	Asking(what string) string
	AppHoldsKeys() bool
	SignerKey() (ssh.PublicKey, error)
	Dir() string
	Release()
}

// Holder takes the owner lock and reads the owner state under it, waiting at most wait for another command's lock. A
// command never holds it while it waits for the browser or the owner, so that the app's own commands run meanwhile.
type Holder func(ctx context.Context, wait time.Duration) (Held, error)

// Owner is the owner's side of a sign-in method change. Hold, Open, Confirm, Ask, Out and Now are required, and Wait,
// FirstWait and HoldWait take their defaults when 0.
type Owner struct {
	Hold      Holder
	Approval  Approval
	Open      loopback.Opener
	Confirm   func(prompt string) (bool, error)
	Ask       func(prompt string) (string, error)
	Out       io.Writer
	Now       func() time.Time
	Wait      time.Duration
	FirstWait time.Duration
	HoldWait  time.Duration
}

// NewOwner returns the Owner of a's owner state. v is the dual verifier of the head, nil for the one that
// [publish.Publisher] makes, and open opens the browser.
func NewOwner(a keys.Admin, v sigdoc.Verifier, open loopback.Opener) Owner {
	in := bufio.NewReader(a.In)
	return Owner{
		Hold: holder(a, v), Open: open, Out: a.Err, Now: a.Now, FirstWait: a.LockWait,
		Confirm: func(prompt string) (bool, error) { return a.Confirm(in, prompt) },
		Ask:     func(prompt string) (string, error) { return askLine(a.Err, in, prompt) },
	}
}

func askLine(w io.Writer, in *bufio.Reader, prompt string) (string, error) {
	if _, err := io.WriteString(w, prompt+" "); err != nil {
		return "", err
	}
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (o Owner) firstWait() time.Duration {
	if o.FirstWait == 0 {
		return keys.DefaultLockWait
	}
	return o.FirstWait
}

func (o Owner) holdWait() time.Duration {
	if o.HoldWait == 0 {
		return DefaultHoldWait
	}
	return o.HoldWait
}

func holder(a keys.Admin, v sigdoc.Verifier) Holder {
	return func(ctx context.Context, wait time.Duration) (Held, error) {
		h, err := a.HoldStateWithin(ctx, wait)
		if err != nil {
			return nil, err
		}
		held, err := over(ctx, a, v, h)
		if err != nil {
			_ = h.Release()
			return nil, err
		}
		return held, nil
	}
}

// over is the [Held] of h, whose locks the caller holds.
func over(ctx context.Context, a keys.Admin, v sigdoc.Verifier, h *keys.HeldState) (*ownerHeld, error) {
	s := h.State
	if !s.Published || s.Head == nil {
		return nil, errNoPolicy
	}
	service, err := s.Service()
	if err != nil {
		return nil, err
	}
	key, err := a.OpenReadKey(ctx, h.Paths.Owner, *s)
	if err != nil {
		return nil, err
	}
	return &ownerHeld{admin: a, locks: h, service: service, read: key, follower: publish.Publisher{Admin: a, Verifier: v}}, nil
}

type ownerHeld struct {
	admin    keys.Admin
	locks    *keys.HeldState
	service  *svc.Service
	read     *keys.ReadKey
	follower publish.Publisher
}

func (h *ownerHeld) Account() keys.Account {
	s := h.locks.State
	return keys.Account{Tenant: s.Tenant, URL: s.CoordinatorURL, Pin: s.CoordinatorPin}
}

func (h *ownerHeld) Call(aud, proc string, body []byte) (string, error) {
	return h.read.Call(aud, proc, body)
}

func (h *ownerHeld) Read(aud, proc string, body []byte) (string, error) {
	return h.read.Read(aud, proc, body)
}

func (h *ownerHeld) Head(ctx context.Context) (policydoc.Doc, error) {
	head, _, err := h.follower.FollowHead(ctx, h.locks.Paths, h.service, h.locks.State, h.read.Read)
	if err != nil {
		return policydoc.Doc{}, err
	}
	return head.Doc(), nil
}

func (h *ownerHeld) SigningGate(ctx context.Context) (*gate.Gate, error) {
	return h.admin.SigningGate(ctx, *h.locks.State)
}

func (h *ownerHeld) Asking(what string) string { return h.locks.State.Asking(what) }

func (h *ownerHeld) AppHoldsKeys() bool { return h.locks.State.AppHoldsKeys() }

func (h *ownerHeld) SignerKey() (ssh.PublicKey, error) { return h.locks.State.SignerKey() }

func (h *ownerHeld) Dir() string { return h.locks.Paths.Owner }

func (h *ownerHeld) Release() { _ = h.locks.Release() }
