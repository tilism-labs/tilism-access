// Package pushanswer is the line that receive prints when it has judged a push: the [Answer] that the host writes and
// [Decode], which reads it back. It is apart from package wire because it needs internal/names and pkg/hostreport, which
// link net, and the spool holds its dependency list to no network package.
package pushanswer

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// MaxAnswer is the most bytes that an answer has, its LF included.
const MaxAnswer = 1 << 16

// ErrNotAnswer wraps every reason that bytes are not a v1 answer. When canon refused them, its sentinel is wrapped too.
var ErrNotAnswer = errors.New("not a v1 push answer")

// Tally is how many objects of a kind came to each outcome, with the outcomes that none came to left out. Each field is
// 1 to wire.MaxFiles when it is there.
type Tally struct {
	Accepted uint64 `bundle:"accepted,omitempty"`
	Deferred uint64 `bundle:"deferred,omitempty"`
	Failed   uint64 `bundle:"failed,omitempty"`
	Refused  uint64 `bundle:"refused,omitempty"`
	Replay   uint64 `bundle:"replay,omitempty"`
	Stale    uint64 `bundle:"stale,omitempty"`
}

// Landed is whether every object of the tally is as the owner wants it: applied or kept, or already there.
func (t Tally) Landed() bool { return t.Deferred+t.Failed+t.Refused == 0 }

func (t Tally) within(limit uint64) bool {
	return t.Accepted <= limit && t.Deferred <= limit && t.Failed <= limit && t.Refused <= limit && t.Replay <= limit && t.Stale <= limit
}

// Answer is receive's answer, which is advisory: only the applied report that the host signs says what it runs. Refused
// holds 1 text of at most hostreport.MaxRefusedText bytes for each refused line.
type Answer struct {
	Applied string   `bundle:"applied"`
	Dangers uint64   `bundle:"dangers"`
	Grants  Tally    `bundle:"grants"`
	Records Tally    `bundle:"records"`
	Refused []string `bundle:"refused"`
	Unread  uint64   `bundle:"unread"`
	V       uint64   `bundle:"v"`
}

// limits are canon's caps for an answer, which hold before a byte is decoded. A text is held to twice the length of a
// refusal notice, because each quote or backslash in it is written as 2 bytes.
var limits = canon.Limits{MaxBytes: MaxAnswer - 1, MaxDepth: 2, MaxKey: len("accepted"), MaxString: 2 * hostreport.MaxRefusedText,
	MaxEntries: wire.MaxFiles, MaxValues: 1 + 7 + 2*6 + wire.MaxFiles, MaxHeld: 16 << 10}

// Decode strictly reads the answer that a host printed, line without its LF, and refuses anything but canon's canonical
// form within the answer's limits. The answer comes from a machine the owner is trying to fix, so a reader shows its texts
// quoted and decides nothing from them, and an error never holds a text.
func Decode(line []byte) (Answer, error) {
	a, err := canon.DecodeChecked(line, limits, check)
	if err != nil {
		return Answer{}, fmt.Errorf("%w: %w", ErrNotAnswer, err)
	}
	return a, nil
}

// check holds a decoded answer to the limits that canon does not know.
func check(a Answer) error {
	switch {
	case a.V != 1:
		return errors.New("v is not 1")
	case a.Applied != "" && !names.ValidPreviousHash(a.Applied):
		return errors.New("applied is neither empty nor a hash")
	case a.Unread > wire.MaxFiles:
		return fmt.Errorf("unread is %d, over the %d lines of a push", a.Unread, wire.MaxFiles)
	case !a.Grants.within(wire.MaxFiles) || !a.Records.within(wire.MaxFiles):
		return fmt.Errorf("a tally counts more than the %d objects of a push", wire.MaxFiles)
	}
	for i, text := range a.Refused {
		if !names.Text(text, 1, hostreport.MaxRefusedText) {
			return fmt.Errorf("refused text %d is not 1 to %d bytes of printable ASCII", i+1, hostreport.MaxRefusedText)
		}
	}
	return nil
}
