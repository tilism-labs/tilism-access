// Package hostanswer is what tlmaccess-apply's one-shot verbs print on standard output and the owner's tool reads back, so that a format has 1 owner and the 2 sides cannot drift. It links
// only canon, because the owner's tool may not link the host's packages.
package hostanswer

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	MaxAnswer = 4 << 10
	// OneShotWait is the longest that a caller waits for a one-shot verb: the apply unit's start timeout, host/cmd's
	// RunTimeout of 40 minutes, and 1 minute for sudo and the verb's own start.
	OneShotWait = 41 * time.Minute

	// NoReport is what root's `tlmaccess-apply status` says on a server that has written no applied report yet, which the
	// owner's tool reads as the server it is, and not as a failure.
	NoReport = "this server has written no applied report yet; tilism local pull asks for one"

	maxVersion = 64
)

// The lines that tlmaccess-apply writes on standard error for the person at the terminal. The owner's tool finds a
// danger line by [DangerNote], so a danger line has 1 shape for both.
const (
	Program = "tlmaccess-apply"
	// NotePrefix starts every line that Program writes on standard error, and no line of sudo's or ssh's.
	NotePrefix = Program + ": "
	// DangerLead follows NotePrefix in a note that says the server is not safe: it is rolled back or its rollback is pending, or
	// a guard that keeps the host service off the network is not in force.
	DangerLead = "danger: "
	DangerNote = NotePrefix + DangerLead
)

// ErrNotAnswer wraps every reason that bytes are not a v1 answer of the type that was asked for. When canon refused them, its
// sentinel is wrapped too, and an error never holds a byte of the host's text.
var ErrNotAnswer = errors.New("not a v1 answer of the host's")

// RolledBack is the answer of `tlmaccess-apply rollback`. RolledBack is true only once sshd has reloaded without tilism's
// drop-in, and Pending is true until then.
type RolledBack struct {
	Pending    bool   `bundle:"pending,omitempty"`
	RolledBack bool   `bundle:"rolled_back"`
	V          uint64 `bundle:"v"`
}

// Liveness is the answer of `tlmaccess-apply status` without root: whether apply runs, when its last run started in seconds
// since the epoch (0 when it has not run), and the host's version.
type Liveness struct {
	Running bool   `bundle:"running,omitempty"`
	Started int64  `bundle:"started,omitempty"`
	V       uint64 `bundle:"v"`
	Version string `bundle:"version"`
}

// DelegateConfig is the answer of `tlmaccess-apply write-delegate-config`: how many rules the file holds, as the host read
// it back after writing it.
type DelegateConfig struct {
	Rules uint64 `bundle:"rules"`
	V     uint64 `bundle:"v"`
}

var limits = canon.Limits{MaxBytes: MaxAnswer - 1, MaxDepth: 1, MaxKey: len("rolled_back"), MaxString: maxVersion,
	MaxEntries: 4, MaxValues: 5, MaxHeld: 4 << 10}

// DecodeRolledBack reads what a host printed as the answer of rollback, strictly: canonical JSON and 1 line end, at most
// MaxAnswer with the line end, the 3 fields and no others, v 1, and exactly 1 of pending and rolled_back true.
func DecodeRolledBack(stdout []byte) (RolledBack, error) {
	return decode(stdout, func(a RolledBack) error {
		switch {
		case a.V != 1:
			return errors.New("v is not 1")
		case a.Pending == a.RolledBack:
			return errors.New("pending and rolled_back are not exactly 1 true")
		}
		return nil
	})
}

// DecodeLiveness reads what a host printed as the answer of status without root, with the rules of [DecodeRolledBack]. The
// version is 1 to 64 bytes of printable ASCII with no space, so that a caller prints it without quoting, and started is not
// negative.
func DecodeLiveness(stdout []byte) (Liveness, error) {
	return decode(stdout, func(a Liveness) error {
		switch {
		case a.V != 1:
			return errors.New("v is not 1")
		case a.Started < 0:
			return errors.New("started is before the epoch")
		case !validVersion(a.Version):
			return fmt.Errorf("version is not 1 to %d bytes of printable ASCII with no space", maxVersion)
		}
		return nil
	})
}

// DecodeDelegateConfig reads the answer of write-delegate-config with the rules of [DecodeRolledBack]. A file with no
// rules is never one that the host wrote.
func DecodeDelegateConfig(stdout []byte) (DelegateConfig, error) {
	return decode(stdout, func(a DelegateConfig) error {
		switch {
		case a.V != 1:
			return errors.New("v is not 1")
		case a.Rules == 0:
			return errors.New("the file holds no rules")
		}
		return nil
	})
}

func decode[T any](stdout []byte, check func(T) error) (T, error) {
	var zero T
	line, ok := bytes.CutSuffix(stdout, []byte("\n"))
	if !ok || len(stdout) > MaxAnswer {
		return zero, fmt.Errorf("%w: it is not 1 line of at most %d bytes", ErrNotAnswer, MaxAnswer)
	}
	a, err := canon.DecodeChecked(line, limits, check)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrNotAnswer, err)
	}
	return a, nil
}

func validVersion(s string) bool {
	if s == "" || len(s) > maxVersion {
		return false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}
