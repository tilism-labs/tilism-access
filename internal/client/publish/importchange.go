package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ImportChange is `tilism change import FILE`: under the owner lock it keeps the change that another device exported in FILE
// once [changes.Verify] holds every signature to a distinct admin key of the head that this device follows. Nothing is signed
// or sent; the change waits for `tilism approve`.
func (p Publisher) ImportChange(ctx context.Context, file string) error {
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		store := filepath.Join(paths.Owner, localstate.PendingPublishFile)
		if err := refuseWhileHeld(ctx, paths, store); err != nil {
			return err
		}
		switch later, err := laterState(*s); {
		case err != nil:
			return err
		case !later:
			return errors.New("this account has no published policy yet, so a change has no head to follow. Run tilism publish first")
		}
		service, err := s.Service()
		if err != nil {
			return err
		}
		readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		head, v, _, err := p.followHead(ctx, paths, service, s, readKey.Read)
		if err != nil {
			return err
		}
		imported, err := p.readImport(ctx, file)
		if err != nil {
			return err
		}
		// A debt of a revocation ([changes.Change.Revoke]) is paid only by the device that approved the owner change, so a
		// change that owes one is never kept here, where nothing would post it first.
		if imported.Revoke != "" {
			return fmt.Errorf("nothing was kept, because the change owes the revocation of the agent %s. Run tilism approve %s on the device that approved it, which posts the revocation and sends the change",
				canon.Quote([]byte(imported.Revoke)), imported.OwnerChange)
		}
		verified, err := changes.Verify(ctx, v, head, imported, p.Admin.Now())
		if err != nil {
			return fmt.Errorf("nothing was kept, because %w", err)
		}
		// A refusal is this device's own record of the service's answer to the pair, so the one that another device's file
		// carries is never kept. So is the owner change that a pair was built for, because a rerun of that ID sends the pair as
		// its own.
		imported.Refused, imported.OwnerChange = changes.NotRefused, ""
		raw, err := changes.Encode(ctx, imported)
		if err != nil {
			return fmt.Errorf("nothing was kept, because %w", err)
		}
		if err := localstate.WriteFile(store, raw); err != nil {
			return err
		}
		p.saysImported(imported.ID(), head.Doc(), verified, len(imported.Grants))
		return nil
	})
}

// refuseWhileHeld is the error of an import while this device holds a change, naming the held change when its file can be
// read. [localstate.PendingPublishExists] is the 1 test of whether a store exists.
func refuseWhileHeld(ctx context.Context, paths localstate.Paths, store string) error {
	switch held, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return err
	case !held:
		return nil
	}
	kept, err := changes.Read(ctx, store)
	if err != nil {
		return fmt.Errorf("this device holds a change that can't be read, so nothing was imported: %w", err)
	}
	return fmt.Errorf("this device holds change %s already, and holds 1 at a time, so nothing was imported. Run tilism change cancel %s to drop it", kept.ID(), kept.ID())
}

// readImport reads the change in file, which must be a regular file on the handle that is read, within the cap of a change file.
func (p Publisher) readImport(ctx context.Context, file string) (changes.Change, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the owner names the file, and a FIFO is refused after the open, which does not block
	if err != nil {
		return changes.Change{}, fmt.Errorf("the change could not be opened: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	switch {
	case err != nil:
		return changes.Change{}, fmt.Errorf("the change could not be read: %w", err)
	case !info.Mode().IsRegular():
		return changes.Change{}, fmt.Errorf("%s is not a regular file, so it is not a change that another device exported", file)
	}
	return changes.ReadFrom(ctx, f, file, cmp.Or(p.maxChangeOverride, changes.MaxBytes))
}

// saysImported prints the change's ID and version, the admin keys that signed it by label, and what it still needs. The labels
// are the head's own and the rest are numbers and hash digits, so no text of the file is printed.
func (p Publisher) saysImported(id string, head policydoc.Doc, v changes.Verified, grants int) {
	say(p.Admin.Out, "Kept change %s (version %d), which these admin keys signed: %s.\n", id, v.Doc.Version, strings.Join(changes.Signed(head, v.Signers), ", "))
	switch missing, short := changes.Lacking(head, v.Doc, grants, v.Signers, v.Policy); {
	case missing > 0:
		say(p.Admin.Out, "It needs %d more of your admin keys. Admin keys that have not signed it: %s.\n", missing, strings.Join(changes.Unsigned(head, v.Signers), ", "))
	case short != nil:
		say(p.Admin.Out, "It %s.\n", changes.Awaits(head, v.Doc, short))
	default:
		say(p.Admin.Out, "It has every signature that it needs.\n")
	}
	say(p.Admin.Out, "Nothing was signed or sent. It waits for tilism approve %s, which is not built yet. It ends when the head moves, or at its expiry, %s. To drop it, run tilism change cancel %s.\n",
		id, expiryOf(v.Doc), id)
}
