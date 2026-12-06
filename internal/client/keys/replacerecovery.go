package keys

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

var (
	// errRecoveryKeysDesignated is a state that has published a policy or stored a head. A tenant designates its recovery keys in
	// its first document, so no replacement changes the pair once that document exists.
	errRecoveryKeysDesignated = errors.New("this device's account is live, because the coordination service accepted its policy, and its first policy designated its recovery keys, so they can't be replaced and nothing was written")
	// errNoRecoveryKeysToReplace is a state that holds no owner key under the flags' label and --pub key, or no 2 recovery
	// keys beside it. A replacement never adds keys that a setup lacks.
	errNoRecoveryKeysToReplace = errors.New("this device holds no owner key under this label with this --pub key beside 2 recovery keys, so it has no recovery keys of this owner to replace, and nothing was written. Run tilism key list to see its keys")
	errNewRecoveryKeyHeld      = errors.New("a policy holds each key once, so the new recovery keys must be 2 different keys that are neither this device's owner key nor its read key, and nothing was written")
)

// replaceRecoveryKeys replaces the recovery keys of a state that waits for the account token, because a tenant designates its
// recovery keys in its first document, so the pair can change then and never after. The caller holds the owner lock.
func (a Admin) replaceRecoveryKeys(ctx context.Context, in machine.SetupInput, s State) error {
	flags := in.Owner
	if err := a.checkLabel(flags.Label); err != nil {
		return err
	}
	if s.Published || s.Head != nil {
		return errRecoveryKeysDesignated
	}
	pub, err := ReadKeyLine(flags.Pub)
	if err != nil {
		return err
	}
	recovery, err := a.appRecoveryKeys(flags.RecoveryPubs)
	if err != nil {
		return err
	}
	recoveryPubs, err := (&State{Keys: recovery}).PublicKeys()
	if err != nil {
		return err
	}
	owner, held := s.keyOf(flags.Label, pub)
	if !held {
		return errNoRecoveryKeysToReplace
	}
	switch {
	case s.holdsAppRecoveryKeys(recoveryPubs):
	case !s.waitsFor(waitAccount):
		return errOtherRecoveryKeys
	default:
		if s, err = s.swapRecoveryKeys(recovery); err != nil {
			return err
		}
		s.RecoveryReplaced = true
		if err := Saved(a.Err, Save(in.Paths.Owner, s)); err != nil {
			return err
		}
	}
	return a.keyStepDone(ctx, in, s, owner)
}

// swapRecoveryKeys is s with its recovery keys replaced by recovery, the i-th under the i-th label, in place so that every
// other key keeps its place and its record. It is [errNoRecoveryKeysToReplace] when s lacks one of the labels as a key of
// kind recovery, and [errNewRecoveryKeyHeld] when a new recovery key is a key that the rest holds ([State.recoveryClash]). s
// is not changed.
func (s State) swapRecoveryKeys(recovery []Key) (State, error) {
	out := s
	out.Keys = slices.Clone(s.Keys)
	for i, label := range recoveryLabels {
		held := out.find(label)
		if held == nil || held.Kind != kindRecovery {
			return State{}, errNoRecoveryKeysToReplace
		}
		*held = recovery[i]
	}
	if label, other, clash := out.recoveryClash(); clash {
		return State{}, fmt.Errorf("the new key for %s is the same key as %s, counting a key and its FIDO twin as 1, and %w", label, other, errNewRecoveryKeyHeld)
	}
	return out, nil
}
