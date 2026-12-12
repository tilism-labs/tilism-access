package keys

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

const (
	outcomeUnlocked  = "unlocked"
	outcomeAlready   = "already"
	outcomeNotNeeded = "not-needed"
)

type unlockResult struct{ outcome, keptBy string }

// UnlockReadKey is `tlmaccess key unlock`: it unlocks a read key kept under a passphrase, so that the commands that sign with it
// ask nothing until the holder ends. An unlock that can't ask is [ErrReadKeyLocked], the only failure that exits 77. A wrong
// passphrase, a missing key file and a holder that does not start are plain failures.
func (a Admin) UnlockReadKey(ctx context.Context) error {
	r, err := a.unlock(ctx)
	if err != nil {
		return err
	}
	if r.outcome == outcomeNotNeeded {
		a.say(a.Out, "This device's read key is %s and needs no unlock.\n", r.keptBy)
		return nil
	}
	state := "is"
	if r.outcome == outcomeAlready {
		state = "is already"
	}
	a.say(a.Out, "This device's read key %s unlocked until %s.\n", state, unlockedUntil(a.Getenv, runtime.GOOS))
	return nil
}

func (a Admin) unlock(ctx context.Context) (unlockResult, error) {
	p, s, err := a.Owner()
	if err != nil {
		return unlockResult{}, err
	}
	recorded, store, err := a.readKeyTarget(ctx, p.Owner, s)
	if errors.Is(err, errReadKeyHeldByHelper) {
		return unlockResult{outcomeNotNeeded, "held by its signer helper"}, nil
	}
	if err != nil {
		return unlockResult{}, err
	}
	if !usesHolder(store) {
		return unlockResult{outcomeNotNeeded, "sealed by " + store.Name()}, nil
	}
	_, held, err := a.openFrom(ctx, p.Owner, store, recorded)
	switch {
	case err != nil:
		return unlockResult{}, err
	case held:
		return unlockResult{outcome: outcomeAlready}, nil
	}
	return unlockResult{outcome: outcomeUnlocked}, nil
}

const unlockJSONVersion = 1

// unlockDoc is the document of `tlmaccess key unlock --json`, with exactly 1 of Outcome and Stop set.
type unlockDoc struct {
	V       int     `json:"v"`
	Outcome *string `json:"outcome"`
	Until   *string `json:"until"`
	Stop    *string `json:"stop"`
}

// unlockStops are the ends of the unlock that the document names, each with the error that [Admin.unlock] gives for it. Any
// other error is no stop: it exits at its own code with no document.
var unlockStops = []struct {
	err  error
	word string
}{
	{ErrPassphraseWrong, "wrong-passphrase"},
	{signer.ErrPassphraseAnswer, "cancelled"},
	{ErrHolderFailed, "holder-failed"},
}

// UnlockStopped is the error of an unlock that ended at a named stop, after the document was written. It wraps the run's
// own error.
type UnlockStopped struct{ error }

func (e UnlockStopped) Unwrap() error { return e.error }

const readKeyRetryLine = "That passphrase does not open this device's read key."

// UnlockReadKeyJSON is `tlmaccess key unlock --json`: [Admin.UnlockReadKey] with the passphrase asked again after a wrong one, up
// to [passphraseTries] times, and its result as a document. A named stop ([unlockStops]) writes the document with `stop` set
// and returns [UnlockStopped]. Any other failure writes nothing.
func (a Admin) UnlockReadKeyJSON(ctx context.Context) error {
	var r unlockResult
	err := a.retryPassphrase(ctx, readKeyOpenPrompt, readKeyRetryLine, func(ask signer.Ask) error {
		b := a
		b.Passphrase = func(string) ([]byte, error) { return ask(ctx, "") }
		var err error
		r, err = b.unlock(ctx)
		return err
	})
	if errors.Is(err, ErrPassphraseWrong) {
		err = fmt.Errorf("%w for this device's read key, so it is still locked", err)
	}
	if err != nil {
		return a.unlockStop(err)
	}
	doc := unlockDoc{V: unlockJSONVersion, Outcome: &r.outcome}
	if r.outcome != outcomeNotNeeded {
		until := holderEnd(a.Getenv, runtime.GOOS)
		doc.Until = &until
	}
	return jsondoc.Write(a.Out, doc)
}

func (a Admin) unlockStop(err error) error {
	for _, s := range unlockStops {
		if !errors.Is(err, s.err) {
			continue
		}
		word := s.word
		if werr := jsondoc.Write(a.Out, unlockDoc{V: unlockJSONVersion, Stop: &word}); werr != nil {
			return werr
		}
		return UnlockStopped{err}
	}
	return err
}
