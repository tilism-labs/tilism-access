package publish

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// The refusals of [Publisher.PublishBreakGlass] that name the key. Each is a stop of [BreakGlassStopID], and neither holds key
// material.
var (
	ErrBreakGlassHeld = errors.New("publish: your policy already holds that key as a break-glass key, so nothing was signed")
	// ErrBreakGlassOtherRole is a key that the head holds in another role, as an admin key, a read key or a recovery key. A key
	// has 1 role, so a key that signs for the account can't also be the emergency key that has to work when it doesn't.
	ErrBreakGlassOtherRole = errors.New("publish: your policy holds that key in another role, and a key has 1 role, so nothing was signed. Make a new key for the break-glass key")
)

const (
	stopBreakGlassHeld      = "already"
	stopBreakGlassOtherRole = "other-role"
)

var breakGlassStops = stopTable{
	{ErrBreakGlassHeld, stopBreakGlassHeld},
	{ErrBreakGlassOtherRole, stopBreakGlassOtherRole},
	{signer.ErrDeclined, stopDeclined},
}

func BreakGlassStopID(err error) string { return breakGlassStops.of(err) }

// checkBreakGlassKey refuses a key that head holds as a break-glass key with [ErrBreakGlassHeld] and a key that it holds in any
// other field with [ErrBreakGlassOtherRole]. A key and its FIDO twin count as 1 ([policydoc.Doc.HoldsSecret]).
func checkBreakGlassKey(head policydoc.Doc, key ssh.PublicKey) error {
	switch {
	case head.HoldsBreakGlass(key):
		return ErrBreakGlassHeld
	case head.HoldsSecret(key):
		return ErrBreakGlassOtherRole
	}
	return nil
}

func breakGlassEdit(key ssh.PublicKey) AppEdit {
	return func(_ context.Context, _ *svc.Service, _ coordinator.Signer, _ string, head policydoc.Doc) (ownerchange.Edit, error) {
		if err := checkBreakGlassKey(head, key); err != nil {
			return ownerchange.Edit{}, err
		}
		line := keyLine(key)
		return ownerchange.Edit{Apply: func(old []byte) ([]byte, error) { return policy.AddBreakGlass(old, line) }}, nil
	}
}

// PublishBreakGlass adds key, the public key of an emergency key that the owner keeps, under `break_glass` of policy.yaml and
// publishes it behind the helper's 1 approval; no private key reaches this device. Above an admin threshold of 1 it is signed
// once and kept, and the result waits for [WaitCoSigners].
func (p Publisher) PublishBreakGlass(ctx context.Context, key ssh.PublicKey) (AppResult, error) {
	return p.PublishAppEdit(ctx, "", breakGlassEdit(key))
}
