package agentdoc

import (
	"errors"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Bounds of a ts, in seconds, against the clock of the party that checks it. The window is short on the behind side
// because a signed request or ask that is held back is a certificate that an attacker can still ask for.
const (
	windowBehind = 300
	windowAhead  = 30
	// storedWindowBehind is 15 minutes because an owner reads a stored request later than the coordinator receives it.
	storedWindowBehind = 15 * 60
)

// ErrWindow is a ts more than 300 seconds behind the checker's clock or more than 30 seconds ahead of it, or 900 seconds
// behind for a stored request. The 2 sides are 1 refusal because the agent's answer is the same, to sign again with a
// clock that is right.
var ErrWindow = errors.New("agentdoc: ts is outside the clock window")

// CheckWindow refuses a document signed at ts, in Unix seconds, when it is more than 300 seconds before now or more than
// 30 seconds after it, with [ErrWindow]. A ts exactly at either bound passes.
func CheckWindow(ts uint64, now time.Time) error { return checkWindow(ts, now, windowBehind) }

// CheckStoredWindow is [CheckWindow] for a reader of a stored request, which is an owner's device or a delegate: it
// refuses a ts more than 900 seconds before the reader's clock or more than 30 seconds after it, with [ErrWindow]. The
// coordinator's own [CheckWindow] is no evidence to a reader that does not trust it.
func CheckStoredWindow(ts uint64, now time.Time) error {
	return checkWindow(ts, now, storedWindowBehind)
}

func checkWindow(ts uint64, now time.Time, behind int64) error {
	at := now.Unix()
	// The bounds are signed and ts is not, so each bound is checked for being below 0 before it becomes a uint64: a latest
	// ts below 0 admits none, and an earliest ts below 0 admits all.
	if latest := at + windowAhead; latest < 0 || ts > uint64(latest) {
		return refuse(ErrWindow, "ts %d is more than %d seconds past the clock", ts, windowAhead)
	}
	if earliest := at - behind; earliest > 0 && ts < uint64(earliest) {
		return refuse(ErrWindow, "ts %d is more than %d seconds behind the clock", ts, behind)
	}
	return nil
}

func limits(maxBytes, maxString, values int) canon.Limits {
	return canon.Limits{MaxBytes: maxBytes, MaxDepth: 1, MaxKey: 10, MaxString: maxString, MaxEntries: values - 1, MaxValues: values, MaxHeld: 4 << 10}
}

func docKind(namespace string, maxBytes int) sigdoc.Kind {
	return sigdoc.Kind{Package: "agentdoc", Namespace: namespace, MaxBytes: maxBytes}
}

func invalid(format string, args ...any) error {
	return canon.Refuse(bundle.ErrInvalid, format, args...)
}

func refuse(sentinel error, format string, args ...any) error {
	return canon.Refuse(sentinel, format, args...)
}

func quote(s string) string { return canon.Quote([]byte(s)) }
