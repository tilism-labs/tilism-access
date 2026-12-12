package publish

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// JoinBlock is a block of a sign-in identity as `tlmaccess signin blocks` shows it. The identity and the time are the coordination
// service's word.
type JoinBlock struct {
	BlockID   string
	Identity  PendingIdentity
	BlockedAt time.Time
}

func joinBlockOf(b *ownerv1.JoinBlock) JoinBlock {
	return JoinBlock{
		BlockID: b.GetBlockId(), Identity: pendingIdentityOf(b.GetIdentity()),
		BlockedAt: time.Unix(int64(b.GetBlockedAt()), 0).UTC(), //nolint:gosec // G115: the wire client holds blocked_at to 2^53-1
	}
}

type blockSession struct {
	service *svc.Service
	tenant  string
	state   keys.State
	read    *keys.ReadKey
}

// openBlockSession opens this device's account under the owner lock, with the read key opened when withReadKey says that a
// call needs it. The lock ends with it, so that a touch never holds another command out.
func (p Publisher) openBlockSession(ctx context.Context, withReadKey bool) (blockSession, error) {
	var sess blockSession
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		switch later, err := laterState(*s); {
		case err != nil:
			return err
		case !later:
			return errors.New("this device follows no published policy, so it has no sign-in blocks to read or change. Run tlmaccess publish first")
		}
		service, err := s.Service()
		if err != nil {
			return err
		}
		sess = blockSession{service: service, tenant: s.Tenant, state: *s}
		if withReadKey {
			sess.read, err = p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		}
		return err
	})
	return sess, err
}

// BlockMethod blocks the sign-in identity of method methodID, for a sign-in that made no join request or whose request has
// ended. It sends only that ID under a call token of the read key, because a block only moves toward no.
func (p Publisher) BlockMethod(ctx context.Context, methodID string) (JoinBlock, error) {
	if err := ownerv1.CheckID(methodID); err != nil {
		return JoinBlock{}, &UsageError{errors.New("--method takes the method_id of a sign-in that tlmaccess status shows, 32 lower-case hexadecimal digits")}
	}
	sess, err := p.openBlockSession(ctx, true)
	if err != nil {
		return JoinBlock{}, err
	}
	block, err := coordinator.BlockJoinMethodIdentity(ctx, sess.service, sess.tenant, sess.read.Call, methodID)
	if err != nil {
		return JoinBlock{}, blockRefusal(err, "the coordination service holds no sign-in method with this ID, so nothing was blocked")
	}
	return joinBlockOf(block), nil
}

// ListJoinBlocks is `tlmaccess signin blocks --json`: the tenant's blocks, newest first. A list that can't be read is an error
// and never an empty list.
func (p Publisher) ListJoinBlocks(ctx context.Context) ([]JoinBlock, error) {
	sess, err := p.openBlockSession(ctx, true)
	if err != nil {
		return nil, err
	}
	listed, err := coordinator.ListJoinBlocks(ctx, sess.service, sess.tenant, sess.read.Read)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedReadToken("the read of the blocks", "Nothing was changed", err)
	case err != nil:
		return nil, fmt.Errorf("the sign-in blocks could not be read: %w", err)
	}
	blocks := make([]JoinBlock, 0, len(listed))
	for _, b := range listed {
		blocks = append(blocks, joinBlockOf(b))
	}
	return blocks, nil
}

// LiftBlock lets the identity that block blockID holds out sign in to the account again. Because that moves toward yes, an admin
// key of this device signs the call with its own touch ([keys.Admin.CallSigner]), and a refused lift is an error, never a lifted
// block.
func (p Publisher) LiftBlock(ctx context.Context, blockID string) error {
	if err := ownerv1.CheckID(blockID); err != nil {
		return &UsageError{errors.New("signin unblock takes the block_id of a block that signin blocks listed, 32 lower-case hexadecimal digits")}
	}
	sess, err := p.openBlockSession(ctx, false)
	if err != nil {
		return err
	}
	say(p.Admin.Err, "%s\n", sess.state.Asking("the lift of the block "+blockID+", which lets the sign-in that it holds out sign in to your account again"))
	err = coordinator.LiftJoinBlock(ctx, sess.service, sess.tenant, p.Admin.CallSigner(ctx, sess.state), blockID)
	if err != nil {
		return blockRefusal(err, "the coordination service holds no block with this ID, so nothing was lifted. Run tlmaccess signin blocks --json to list the blocks")
	}
	return nil
}

func blockRefusal(err error, notFound string) error {
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return errors.New(notFound)
	case connect.CodeOf(err) == connect.CodeResourceExhausted:
		return fmt.Errorf("the coordination service holds the most blocks that an account may have, 64, so nothing was blocked. Lift one with tlmaccess signin unblock BLOCK_ID, which tlmaccess signin blocks --json lists: %w", err)
	case coordinator.Unauthenticated(err):
		return coordinator.RefusedToken("the call about a sign-in block", "Nothing was changed, and the command can run again", err)
	}
	return fmt.Errorf("the coordination service did not take the call about a sign-in block, so nothing was changed: %w", err)
}
