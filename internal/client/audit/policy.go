package audit

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// OwnerPolicy is the [Policy] of an owner device: [publish.Publisher.FollowHead] follows the policy chain, and State is the
// owner state that the caller holds under [keys.Admin.LockedState], which the follow moves onto the head.
type OwnerPolicy struct {
	Publisher publish.Publisher
	Paths     localstate.Paths
	Service   *svc.Service
	State     *keys.State
	Read      coordinator.Signer
}

func (p OwnerPolicy) Floor() uint64 {
	if p.State.Head == nil {
		return 0
	}
	return p.State.Head.Version
}

// Anchor is the anchor of the follower's record, or the one that [publish.Publisher.FollowHead] writes when the record is
// not there yet, which is the owner state's own head.
func (p OwnerPolicy) Anchor(ctx context.Context) (uint64, string, error) {
	saved, ok, err := p.Archive().Load(ctx)
	switch {
	case err != nil:
		return 0, "", err
	case !ok:
		a := p.State.Anchor()
		return a.Version, a.Hash, nil
	}
	return saved.Anchor.Version, saved.Anchor.Hash, nil
}

func (p OwnerPolicy) Archive() *policyarchive.Store { return policyarchive.New(p.Paths.Owner) }

// Follow follows the policy chain to the coordinator's head. A head that has lapsed is [policydoc.ErrExpired].
func (p OwnerPolicy) Follow(ctx context.Context) (uint64, error) {
	head, _, err := p.Publisher.FollowHead(ctx, p.Paths, p.Service, p.State, p.Read)
	if err != nil {
		return 0, err
	}
	return head.Doc().Version, nil
}
