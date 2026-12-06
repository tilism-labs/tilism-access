package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// errTerminalPublished refuses the app's takeover of a terminal recovery whose keys may be in the account already: the head holds
// a key of this device, the read key is no longer staged, a signed pair waits, or the head can't be read.
var errTerminalPublished = errors.New("this device's recovery was started in the terminal, and its keys may already be in your account, so the app can't take it over and nothing was changed. To set this device up again, run the recovery with new keys for it (--fresh-state), which retires this state, after your account has removed this device's old keys if it still holds them")

// checkTerminalTakeover allows the takeover of s only while nothing could have put the terminal's keys into the account: the
// head holds no key of this device, the read key is still staged, and no signed pair waits. Every other case, an unreadable head
// included, is [errTerminalPublished].
func (p Publisher) checkTerminalTakeover(ctx context.Context, paths localstate.Paths, s keys.State) error {
	head, err := p.StateHead(ctx, paths, s)
	if err != nil {
		return fmt.Errorf("%w (the state's head can't be read: %w)", errTerminalPublished, err)
	}
	waits, err := localstate.PendingPublishExists(paths.Owner)
	if err != nil {
		return fmt.Errorf("%w (the pair that may wait can't be looked up: %w)", errTerminalPublished, err)
	}
	if s.HoldsDeviceKey(head.Doc()) || !s.ReadKeyStaged || waits {
		return errTerminalPublished
	}
	return nil
}

// takeOverTerminal makes old the app's state, keeping the terminal's choice of lost devices and kept IDs so that later steps
// ask nothing twice and post no record twice. The terminal's keys outside the directory are ended only after the new state is
// saved, so a crash leaves a state that goes on as the app's, and a failure to end them does not fail the run.
func (p Publisher) takeOverTerminal(ctx context.Context, run appRecoverRun, old keys.State) error {
	head, err := p.StateHead(ctx, run.paths, old)
	if err != nil {
		return err
	}
	admin, err := adminKeyOf(head.Doc(), run.backup)
	if err != nil {
		return err
	}
	s, err := old.AppTakeover(run.own, run.key, admin)
	if err != nil {
		return err
	}
	if err := s.Follow(head.Doc(), head.Bytes()); err != nil {
		return err
	}
	if err := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, s)); err != nil {
		return err
	}
	if err := p.Admin.RetireDevice(ctx, run.paths.Owner, old, nil); err != nil {
		say(p.Admin.Err, "tilism: the recovery was taken over, and not all that the terminal's recovery kept of its keys outside %s was removed, though this device no longer uses them: %v\n", run.paths.Owner, err)
	}
	return nil
}
