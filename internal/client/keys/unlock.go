package keys

import (
	"context"
	"errors"
	"runtime"
)

// UnlockReadKey is `tilism key unlock`: it unlocks a read key kept under a passphrase, so that the commands that sign with it
// ask nothing until the holder ends. An unlock that can't ask is [ErrReadKeyLocked], the only failure that exits 77. A wrong
// passphrase, a missing key file and a holder that does not start are plain failures.
func (a Admin) UnlockReadKey(ctx context.Context) error {
	p, s, err := a.Owner()
	if err != nil {
		return err
	}
	recorded, store, err := a.readKeyTarget(ctx, p.Owner, s)
	if errors.Is(err, errReadKeyHeldByHelper) {
		a.say(a.Out, "This device's read key is held by its signer helper and needs no unlock.\n")
		return nil
	}
	if err != nil {
		return err
	}
	if !usesHolder(store) {
		a.say(a.Out, "This device's read key is sealed by %s and needs no unlock.\n", store.Name())
		return nil
	}
	_, held, err := a.openFrom(ctx, p.Owner, store, recorded)
	if err != nil {
		return err
	}
	state := "is"
	if held {
		state = "is already"
	}
	a.say(a.Out, "This device's read key %s unlocked until %s.\n", state, unlockedUntil(a.Getenv, runtime.GOOS))
	return nil
}
