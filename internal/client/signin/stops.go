package signin

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// None of these errors holds the document, its signature, the code, the verifier or a run ID.
var (
	ErrNotAdminKey  = errors.New("signin: the key that signs for this device is not an admin key of the policy that you follow, so it can't change your sign-in methods. Nothing was signed")
	ErrNotSigned    = errors.New("signin: the signer didn't sign the change, so nothing changed")
	ErrNoRun        = errors.New("signin: this device has no add under way that this code can finish, so nothing was added. Start the add again")
	ErrNotListed    = errors.New("signin: your account lists no sign-in method with that ID now, so nothing was signed")
	ErrMethod       = errors.New("signin: the coordination service refused the change: its record of this sign-in method doesn't match what this device signed, or an account already uses this sign-in, yours included. Nothing changed")
	ErrClock        = errors.New("signin: the coordination service refused the change because this device's clock and the coordination service's differ by more than 5 minutes. Nothing changed")
	ErrUntrustedKey = errors.New("signin: the coordination service doesn't trust this device's key as an owner key of your account. Nothing changed")
	ErrAudience     = errors.New("signin: the coordination service refused the change because it names another account or coordination service. Nothing changed")
	// ErrSpent is Spent: other bytes spent the change ID, since a resend of the same bytes answers DUPLICATE.
	ErrSpent          = errors.New("signin: the coordination service says another change used this change's ID already, so this one was not applied. Run the command again")
	ErrFull           = errors.New("signin: your account holds 64 sign-in methods, the most that it can, so the coordination service added none. Remove a method first")
	ErrRefused        = errors.New("signin: the coordination service refused the change, so nothing changed")
	ErrUnknownOutcome = errors.New("signin: the coordination service didn't answer whether the change applied. Run tilism status to see your sign-in methods, and run the command again if the change isn't there")
)

type stop struct {
	err     error
	word    string
	refusal ownerv1.Refusal
}

// stops is that table. A word may end several rows, and the first row whose error an end is decides its word.
var stops = []stop{
	{err: console.ErrNoConsole, word: "no-console"},
	{err: ErrTerminalSigner, word: "terminal-signer"},
	{err: ErrTooManyRuns, word: "busy"},
	{err: ErrNoApple, word: "not-offered"},
	{err: ErrNoRun, word: "start-again"},
	{err: ErrNotFinished, word: "start-again"},
	{err: ErrOtherProvider, word: "bad-record"},
	{err: ErrNotListed, word: "not-listed"},
	{err: ErrNotAdminKey, word: "not-admin"},
	{err: ErrNotSigned, word: "not-signed"},
	{err: ErrDeclined, word: "not-signed"},
	{err: ErrMethod, word: "method", refusal: ownerv1.Refusal_REFUSAL_METHOD},
	{err: ErrClock, word: "clock", refusal: ownerv1.Refusal_REFUSAL_EXPIRED},
	{err: ErrClock, word: "clock", refusal: ownerv1.Refusal_REFUSAL_WINDOW},
	{err: ErrUntrustedKey, word: "untrusted-key", refusal: ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY},
	{err: ErrAudience, word: "refused", refusal: ownerv1.Refusal_REFUSAL_SCOPE},
	{err: ErrSpent, word: "refused", refusal: ownerv1.Refusal_REFUSAL_SPENT},
	{err: ErrFull, word: "full"},
	{err: ErrRefused, word: "refused"},
	{err: ErrUnknownOutcome, word: "unknown"},
}

// Stop is the word of err in the app's forms, and false for an error that is no end of the table, which comes only before
// anything was signed.
func Stop(err error) (string, bool) {
	for _, s := range stops {
		if errors.Is(err, s.err) {
			return s.word, true
		}
	}
	return "", false
}

func refusalOf(r ownerv1.Refusal) error {
	for _, s := range stops {
		if s.refusal != ownerv1.Refusal_REFUSAL_UNSPECIFIED && s.refusal == r {
			return s.err
		}
	}
	return refused{fmt.Errorf("signin: the coordination service refused the change with %s. Nothing changed", r)}
}

type refused struct{ error }

func (r refused) Is(target error) bool { return target == ErrRefused }

func (r refused) Unwrap() error { return r.error }
