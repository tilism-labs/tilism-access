package closure

import (
	"errors"
	"fmt"
)

// The ends of a run, matched with errors.Is by the caller's table of stop words. Their text is the line that the terminal
// prints, so it names no key material.
var (
	// ErrOtherTenant is a --confirm-tenant that is not the owner state's tenant, before anything is read from the
	// coordination service. It is a usage error.
	ErrOtherTenant = errors.New("this device's owner state is of another account than --confirm-tenant names, so nothing was read or signed. Run tlmaccess status --json to see its account")
	// ErrHeadNotConfirmed is a --confirm-head that is not the hash of the head that this run followed, because the head
	// moved under the owner's yes. Nothing was signed. It is a usage error.
	ErrHeadNotConfirmed = errors.New("your account's policy moved since the preview that you confirmed, so nothing was signed. Run tlmaccess account close --json again to see what it closes now")
	// ErrNoHead is an owner state that follows no published policy, so the run ends before any question.
	ErrNoHead = errors.New("this account has published no policy yet, and an account closes only under its published policy, so nothing was signed. Publish the account's first policy first with tlmaccess publish")

	// ErrKeyFile is a device whose key that signs is a key file. A closure signature takes a fresh user approval, which a
	// passphrase typed in a terminal is not, so the run ends before anything is read or signed.
	ErrKeyFile = errors.New("this device signs with a key file, and closing an account takes a device's own approval, such as its biometric prompt or a security key's touch, which a key file can't give, so nothing was read or signed. Close the account from the Tilism Access app, or from a device whose admin key is a security key")

	// ErrTooFewDevices is a head whose closing keys ([policydoc.ClosureKeys]), its admin keys that are neither recovery
	// keys nor key files, number fewer than its threshold, so no set of signers meets the need. It is the stop
	// `too-few-devices`.
	ErrTooFewDevices = errors.New("this account has fewer devices than closing it needs, so it can't be closed and nothing was signed. Add a device first")
	// ErrCandidateRefused is a live candidate closure that fails its check or a signature, so the run builds none of its
	// own over it. It is the stop `candidate-refused`.
	ErrCandidateRefused = errors.New("the coordination service holds a closure of this account that this device can't verify, so nothing was signed")
	// ErrMethodsUnread is a read of the sign-in methods that failed, so the owner can't be shown which identities become
	// free. It is the stop `methods-unread`.
	ErrMethodsUnread = errors.New("the coordination service's list of your sign-in methods could not be read, so you can't see which identities a closure frees, and nothing was signed. Try again")
	// ErrDeclined is the owner's no to the screen, before anything was signed or posted. It is the stop `declined`.
	ErrDeclined = errors.New("not confirmed, so nothing was signed or sent")
	// ErrHeadMoved is the coordination service's refusal of the closure as `Head`: the head that it names is not the
	// stored one. It is the stop `head-moved`.
	ErrHeadMoved = errors.New("the coordination service holds a newer policy of this account than the one that this closure names, so it closed nothing. Run tlmaccess account close again to close under the new policy")
	// ErrExpired is the refusal `Expired`, or a closure whose life ended before its post or its resend. It is the stop
	// `expired`.
	ErrExpired = errors.New("the closure's 5 minutes ran out before the coordination service took it, so it closed nothing. Run tlmaccess account close again")
	// ErrClockOff is the refusal `NotYetValid`, which is this device's clock ahead of the service's. It is the stop
	// `clock-off`.
	ErrClockOff = errors.New("the coordination service says that the closure was made in its future, so this device's clock is ahead of the service's. Set this device's clock right and run tlmaccess account close again")
	// ErrService is a post and its 1 resend that got no verdict. The closure may have landed, and nothing was erased. It
	// is the stop `service`.
	ErrService = errors.New("the coordination service did not answer the closure, so this device can't tell whether it closed the account, and nothing was erased. Run tlmaccess status --json, which reports an account that closed, and if it reports none, run tlmaccess account close again")
	// ErrRefused is any other refusal of the closure by the coordination service. It is the stop `refused`.
	ErrRefused = errors.New("the coordination service refused the closure, so it closed nothing")
	// ErrNotKnown is a resend that the coordination service answered `unauthenticated`, or a `deleted` that the posted
	// signers don't support. This device can't tell a closure from a service that is faulty or hostile, so it erased
	// nothing. It is the stop `not-known`.
	ErrNotKnown = errors.New("the coordination service no longer knows this device's account, or says that it closed it when this device can't confirm that, so nothing was erased")
	// ErrEndFailed is a tenant that is gone and an end of the account on this device that failed part way. It is the stop
	// `end-failed`.
	ErrEndFailed = errors.New("your account is closed, and removing it from this device failed part way")
)

func notKnown(tenant string) error {
	return fmt.Errorf("%w. If you closed the account, remove it from this device with tlmaccess state end-account --confirm-tenant %s", ErrNotKnown, tenant)
}

func endFailed(tenant string, err error) error {
	return fmt.Errorf("%w. Run tlmaccess state end-account --confirm-tenant %s to finish: %w", ErrEndFailed, tenant, err)
}
