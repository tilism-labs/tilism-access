package keys

import (
	"context"
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
)

var (
	errAccountLive = errors.New("this device's account is live, because the coordination service accepted its policy, so the account was not dropped and nothing was written")
	errDropJoining = errors.New("this device is joining its owner's account by a device invite, and only an account that this device made can be dropped, so nothing was written." +
		" Run " + joinCommand + " with the invite's device token to finish the join")
	errDropKeptChange = errors.New("this device keeps a change, signed for the account that it records, so the account was not dropped and nothing was written." +
		" Run tlmaccess change cancel with the change's ID, which tlmaccess status shows, and then run this again")
	errNoAccountToDrop = errors.New("this device has no owner key, so it has no account to drop, and nothing was written. " +
		machine.SetUpAgain("to run tlmaccess init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --recovery-pub FILE --recovery-pub FILE for its first key"))
	// errDropOtherKey is used and not [errOtherKey], whose message would send a done owner to a state directory that
	// [machine.Machine] refuses, because the mode mark is beside the default owner directory.
	errDropOtherKey = errors.New("this device's owner key is not the one that the flags name, so nothing was written. Run tlmaccess key list to see it. " +
		machine.SetUpAgain("for a second owner key"))
)

// dropAccount drops the recorded account and its token and clears the setup's done mark, after refusing a state that stores a
// head, records a join's account or keeps a change. It keeps every key, runs no helper and asks no passphrase. state.json is
// written before the mode file, so a stop between the 2 leaves a state that a rerun finishes.
func (a Admin) dropAccount(ctx context.Context, in machine.SetupInput) error {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	s, err := Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	k, err := a.droppable(in, s)
	if err != nil {
		return err
	}
	if s.Tenant != "" || s.CoordinatorURL != "" || s.CoordinatorPin != "" || s.ConsoleURL != "" || s.NewAccount {
		s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.ConsoleURL, s.NewAccount = "", "", "", "", false
		if err := Saved(a.Err, Save(in.Paths.Owner, s)); err != nil {
			return err
		}
	}
	if err := clearOwnerDone(in.Paths.Mode); err != nil {
		return err
	}
	return a.keyStepDone(ctx, in, s, k)
}

// droppable is the owner key of s that the drop's flags name, or the refusal of s. The account must be none or one that this
// device's own account step recorded, and s must give the anchor flags of the drop's document before anything is written.
func (a Admin) droppable(in machine.SetupInput, s State) (Key, error) {
	if s.Head != nil || s.Published {
		return Key{}, errAccountLive
	}
	if s.JoinsAnAccount() {
		return Key{}, errDropJoining
	}
	switch kept, err := localstate.PendingPublishExists(in.Paths.Owner); {
	case err != nil:
		return Key{}, err
	case kept:
		return Key{}, errDropKeptChange
	}
	if s.waitsFor(waitDeviceKey) {
		return Key{}, errNoAccountToDrop
	}
	if err := a.checkLabel(in.Owner.Label); err != nil {
		return Key{}, err
	}
	pub, err := ReadKeyLine(in.Owner.Pub)
	if err != nil {
		return Key{}, err
	}
	k, held := s.keyOf(in.Owner.Label, pub)
	if !held {
		return Key{}, errDropOtherKey
	}
	if _, err := AnchorFlags(s); err != nil {
		return Key{}, err
	}
	return k, nil
}

// clearOwnerDone marks the owner setup started in the mode file at path, and writes nothing when it is started already. The
// caller holds the mode lock.
func clearOwnerDone(path string) error {
	stored, err := machine.Read(path)
	if err != nil || stored[machine.Owner] == machine.Started {
		return err
	}
	return machine.SetState(path, machine.Owner, machine.Started)
}
