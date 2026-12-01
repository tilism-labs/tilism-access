package publish

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// DismissRestore records on this device that the checklist item with id and name needs no step, so `status --json` leaves it out
// of `restore`. It hides what the removals up to the held head took, not what a later removal takes again, and a device that
// holds no head is an error.
func (p Publisher) DismissRestore(_ context.Context, id, name string) error {
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		if s.Head == nil {
			return errors.New("this device holds no policy yet, so no removal has taken anything from it and there is nothing to dismiss")
		}
		s.Dismiss(id, name, s.Head.Version)
		if err := keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s)); err != nil {
			return err
		}
		say(p.Admin.Out, "Dismissed %s on this device.\n", describeItem(id, name))
		return nil
	})
}

func describeItem(id, name string) string {
	if name == "" {
		return id
	}
	return id + " " + name
}
