package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// pairLinks returns the hash of a signed pair's policy and the hash that the policy names as its previous. A policy that does
// not parse is an error, because no test can say where the pair stands.
func pairLinks(pair *ownerv1.PublishPolicyRequest) (own, previous string, err error) {
	object := pair.GetPolicy().GetObject()
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		return "", "", err
	}
	return policydoc.Hash(object), draft.DraftDoc().Previous, nil
}

// pairHeadMoved is whether head is neither the pair's policy nor the policy that the pair follows, so that no run can ever send
// the pair. The caller passes a head that [followHead] returned in this run, so a stale answer never reads as a move.
func pairHeadMoved(head policydoc.Parsed, pair *ownerv1.PublishPolicyRequest) (bool, error) {
	own, previous, err := pairLinks(pair)
	if err != nil {
		return false, err
	}
	return head.Hash() != own && head.Hash() != previous, nil
}

type pairFate int

const (
	pairStands pairFate = iota
	pairLanded
	pairMoved
)

// fateAfterFollow follows the head again, with read tokens of read, and says where pair stands against it. An error is a
// follow that failed or a pair that does not parse, which says nothing of the pair, so the caller keeps it.
func (p Publisher) fateAfterFollow(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, read coordinator.Signer, pair *ownerv1.PublishPolicyRequest) (pairFate, policydoc.Parsed, error) {
	head, _, _, err := p.followHead(ctx, paths, service, s, read)
	if err != nil {
		return pairStands, policydoc.Parsed{}, err
	}
	own, _, err := pairLinks(pair)
	if err != nil {
		return pairStands, policydoc.Parsed{}, err
	}
	moved, err := pairHeadMoved(head, pair)
	switch {
	case err != nil:
		return pairStands, policydoc.Parsed{}, err
	case head.Hash() == own:
		return pairLanded, head, nil
	case moved:
		return pairMoved, head, nil
	}
	return pairStands, head, nil
}

// deadPair is the error of a run that found its pair can never be sent, because the head moved, and removed it. head is the
// verified head that it moved to.
type deadPair struct{ head policydoc.Parsed }

func (*deadPair) Error() string {
	return "the head moved, so the policy that was signed for the head before it can never be sent, and it was removed"
}

// dropDeadPair removes a pair that can never land: the grants documents that were kept for it first, and then file. A crash
// between the 2 leaves a pair with no held documents, which the next run removes again.
func (p Publisher) dropDeadPair(paths localstate.Paths, file string, grants []signedGrants) error {
	p.dropGrants(paths, grants)
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the signed pair in %s can never be sent, and it could not be removed: %w", file, err)
	}
	return nil
}
