package publish

import (
	"context"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// CancelChange is `tilism change cancel`: under the owner lock it removes the change that this device keeps when its ID is
// id. It needs no network and no key unless the change owes its agent's revocation, which is posted or held first. It is
// [changes.ErrNoChange] when nothing is kept and [changes.ErrOtherChange] for another ID, and the file stays for both.
func (p Publisher) CancelChange(ctx context.Context, id string) error {
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
		if kept, err := changes.Read(ctx, file); err == nil && kept.HasID(id) {
			removal, err := p.settleOwed(ctx, paths, s, file, &kept)
			if err != nil {
				return err
			}
			removal.tell(p.Admin.Err)
		}
		gone, err := changes.Cancel(ctx, file, id)
		if err != nil {
			return err
		}
		say(p.Admin.Out, "Cancelled change %s, which this device kept and had not sent.\n", gone.ID())
		say(p.Admin.Out, "A signer app that keeps a baseline refuses to sign that version again. A device that imported the change can still complete it until the head moves or it expires.\n")
		return nil
	})
}
