package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// State is the 1 word that `tilism status --json` gives a server: the first of [stateOrder] that holds. Only [StateCurrent]
// means that the host runs what the head expects.
type State string

const (
	StateUnreadable   State = "unreadable"
	StateNotEnrolled  State = "not-enrolled"
	StateNoReport     State = "no-report"
	StateUnverifiable State = "unverifiable"
	StateClockAhead   State = "clock-ahead"
	StateStale        State = "stale"
	StateWaiting      State = "waiting"
	// StateUnconfirmed is a report that names the expected document from a pin that nothing but the owner's own answer
	// vouched for ([enrol.NotConfirmed]), which never counts as applied.
	StateUnconfirmed   State = "unconfirmed"
	StateBehind        State = "behind"
	StateAhead         State = "ahead"
	StateOtherDocument State = "other-document"
	// StateNeedsLook is a host whose every other check passes and whose report carries at least 1 look finding of its own
	// ([enrol.FindingSet]), which `tilism status` exits 3 for.
	StateNeedsLook State = "needs-look"
	// StateCurrent is a host whose fresh, verified report names the expected document, from a pin that vouches for its key, and
	// carries no look.
	StateCurrent State = "current"
)

// stateOrder is the order in which the first state that holds wins.
var stateOrder = []State{
	StateUnreadable, StateNotEnrolled, StateNoReport, StateUnverifiable, StateClockAhead, StateStale, StateWaiting,
	StateUnconfirmed, StateBehind, StateAhead, StateOtherDocument, StateNeedsLook, StateCurrent,
}

// ReportFact is what a verified report of a server says of it: when it was made, by its signed ts, and the version of the
// grants document that it names, nil when the host has applied none.
type ReportFact struct {
	At      time.Time
	Applied *uint64
}

type Head struct {
	Version uint64
	Hash    string
	Admins  []Admin
}

// KeptChange is the pair that this device keeps for its next publish: its ID, which `tilism change cancel` takes, its
// policy's version and hash, and how the service's last refusal of it ended ([changes.NotRefused] when none came).
type KeptChange struct {
	ID      string
	Version uint64
	Hash    string
	Refused changes.Refusal
}

// keptChange is the pair that paths keeps, read from its file alone. It is nil when no file is there, and a file that can't be
// read is the error, because a pair that status hid would be taken for none.
func keptChange(ctx context.Context, paths localstate.Paths) (*KeptChange, error) {
	kept, err := changes.Read(ctx, filepath.Join(paths.Owner, localstate.PendingPublishFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := kept.Doc()
	if err != nil {
		return nil, fmt.Errorf("the change that this device keeps has no policy that can be read: %w", err)
	}
	return &KeptChange{ID: kept.ID(), Version: doc.Version, Hash: kept.Hash(), Refused: kept.Refused}, nil
}

type Admin struct {
	Label       string
	Fingerprint string
}

func newHead(head policydoc.Doc, hash string) (*Head, error) {
	h := &Head{Version: head.Version, Hash: hash, Admins: []Admin{}}
	for _, k := range head.AdminKeys.All() {
		pub, err := names.KeyLine(k.Key)
		if err != nil {
			return nil, err
		}
		h.Admins = append(h.Admins, Admin{Label: k.Label, Fingerprint: ssh.FingerprintSHA256(pub)})
	}
	return h, nil
}

func tagsOf(host policydoc.Host) []string {
	tags := make([]string, 0, host.Tags.Len())
	for _, tag := range host.Tags.All() {
		tags = append(tags, tag)
	}
	return tags
}

func fingerprintOf(line string) string {
	pub, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

func (l *ServerLine) look(state State, text string) {
	l.Look = append(l.Look, text)
	l.holds(state)
}

// holds makes state the state of l when it comes before the state that l has, so the result does not depend on the
// order in which looks are found.
func (l *ServerLine) holds(state State) {
	if l.State == "" || slices.Index(stateOrder, state) < slices.Index(stateOrder, l.State) {
		l.State = state
	}
}
