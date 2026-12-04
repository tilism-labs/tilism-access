package closure

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Owner is `tilism account close` over the owner state of Admin. Verifier is the dual verifier of the head, with nil meaning
// the one that [publish.Publisher] makes.
type Owner struct {
	Admin    keys.Admin
	Verifier sigdoc.Verifier
}

// Flow takes the mode lock and the owner lock, as every command that changes owner state does, and holds them until the
// post's answer.
func (o Owner) Flow() Flow {
	p := o.publisher()
	return Flow{Hold: o.hold, End: p.EndAccount, Now: o.Admin.Now, Err: o.Admin.Err}
}

func (o Owner) publisher() publish.Publisher {
	return publish.Publisher{Admin: o.Admin, Verifier: o.Verifier}
}

// hold waits for another command's lock for Admin's own bound, and a lock that is held for all of it is
// [localstate.ErrBusy] before anything is read.
func (o Owner) hold(context.Context) (Held, error) {
	h, err := o.Admin.HoldState()
	if err != nil {
		return nil, err
	}
	return &ownerHeld{o: o, locks: h}, nil
}

// ownerHeld is the [Held] of 1 hold of the owner state. The read key is opened at the first read, so a --confirm-tenant of
// another account asks for no passphrase.
type ownerHeld struct {
	o     Owner
	locks *keys.HeldState
	read  *keys.ReadKey
}

func (h *ownerHeld) Tenant() string { return h.locks.State.Tenant }

func (h *ownerHeld) Service() (*svc.Service, error) { return h.locks.State.Service() }

func (h *ownerHeld) reader(ctx context.Context) (*keys.ReadKey, error) {
	if h.read == nil {
		key, err := h.o.Admin.OpenReadKey(ctx, h.locks.Paths.Owner, *h.locks.State)
		if err != nil {
			return nil, err
		}
		h.read = key
	}
	return h.read, nil
}

func (h *ownerHeld) Head(ctx context.Context) (policydoc.Parsed, sigdoc.Verifier, error) {
	s := h.locks.State
	if !s.Published || s.Head == nil {
		return policydoc.Parsed{}, nil, ErrNoHead
	}
	service, err := s.Service()
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	read, err := h.reader(ctx)
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	return h.o.publisher().FollowHead(ctx, h.locks.Paths, service, s, read.Read)
}

func (h *ownerHeld) Candidate(ctx context.Context) (*commonv1.Entry, error) {
	return withReader(ctx, h, coordinator.GetClosure)
}

func (h *ownerHeld) Methods(ctx context.Context) (*ownerv1.ListSignInMethodsResponse, error) {
	return withReader(ctx, h, coordinator.ListSignInMethods)
}

func withReader[R any](ctx context.Context, h *ownerHeld, read func(context.Context, *svc.Service, string, coordinator.Signer) (R, error)) (R, error) {
	var zero R
	service, err := h.Service()
	if err != nil {
		return zero, err
	}
	key, err := h.reader(ctx)
	if err != nil {
		return zero, err
	}
	return read(ctx, service, h.Tenant(), key.Read)
}

func (h *ownerHeld) Key() (Key, error) {
	s := h.locks.State
	label := s.SignerLabel()
	if label == "" {
		return Key{}, nil
	}
	pub, err := s.SignerKey()
	if err != nil {
		return Key{}, err
	}
	return Key{Label: label, Pub: pub, File: s.SignsWithKeyFile()}, nil
}

func (h *ownerHeld) Asking(what string) string { return h.locks.State.Asking(what) }

func (h *ownerHeld) Open(ctx context.Context) (Signer, error) {
	g, err := h.o.Admin.SigningGate(ctx, *h.locks.State)
	if err != nil {
		return nil, err
	}
	return gateSigner{g: g}, nil
}

func (h *ownerHeld) Post(ctx context.Context, closure *commonv1.Entry) (*ownerv1.PostClosureResponse, error) {
	service, err := h.Service()
	if err != nil {
		return nil, err
	}
	return coordinator.PostClosure(ctx, service, h.Tenant(), h.o.Admin.CallSigner(ctx, *h.locks.State), closure)
}

func (h *ownerHeld) Release() { _ = h.locks.Release() }

type gateSigner struct {
	g *gate.Gate
}

func (s gateSigner) SignClosure(doc []byte) ([]byte, error) {
	if err := s.g.Register(readauth.ClosureNamespace, doc); err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(s.g, readauth.ClosureNamespace, doc)
	if err != nil {
		return nil, fmt.Errorf("closure: signing the closure: %w", err)
	}
	return sig, nil
}
