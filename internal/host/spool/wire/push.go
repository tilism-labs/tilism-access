package wire

import (
	"bytes"
	"errors"
	"fmt"
)

// One run's limits on what it reads of its inbox, which is what a push holds.
const (
	MaxFiles    = 16
	MaxRunBytes = 8<<20 + 512<<10
)

// MaxPush is the most bytes that a push holds: what 1 run reads of its own inbox, and a line end for each of the lines
// that a run reads.
const MaxPush = MaxRunBytes + MaxFiles

// ErrPush wraps every reason that a push is refused whole, before any of its lines is judged.
var ErrPush = errors.New("push refused whole")

var ErrSyncProof = errors.New("a push carries no sync proof")

// ErrInboxKind is why a line of kind policy, marker or request is refused: those are kinds of the inbox that only sync
// writes.
var ErrInboxKind = errors.New("a push carries no policy file, marker or request")

// LineRefusal is a line of a push that failed the envelope rules, by its number from 1. Why wraps ErrEnvelope when
// [Parse] refused the line, is ErrSyncProof when the line was a sync proof, and is ErrInboxKind when it was a policy file,
// a marker or a request.
type LineRefusal struct {
	Line int
	Why  error
}

// Push is a push as ParsePush read it: Items holds the envelopes that passed, in the order of the lines, and Lines says why
// each of the others failed.
type Push struct {
	Items []Envelope
	Lines []LineRefusal
}

// ParsePush reads a push: 1 to MaxFiles lines, each 1 envelope and an LF. A push over MaxPush, empty, cut short of its
// last LF or longer than MaxFiles lines is refused whole with ErrPush. Otherwise each line is judged alone, refused when
// [Parse] refuses it or when it is a sync proof, a policy file, a marker or a request, and holds back no other.
func ParsePush(raw []byte) (Push, error) {
	switch lines := bytes.Count(raw, []byte{'\n'}); {
	case len(raw) > MaxPush:
		return Push{}, fmt.Errorf("%w: %d bytes, over the %d that a push may have", ErrPush, len(raw), MaxPush)
	case len(raw) == 0:
		return Push{}, fmt.Errorf("%w: it is empty", ErrPush)
	case raw[len(raw)-1] != '\n':
		return Push{}, fmt.Errorf("%w: it does not end in a line end", ErrPush)
	case lines > MaxFiles:
		return Push{}, fmt.Errorf("%w: %d lines, over the %d that a push may have", ErrPush, lines, MaxFiles)
	}
	var p Push
	n := 0
	for line := range bytes.Lines(raw) {
		n++
		e, err := Parse(bytes.TrimSuffix(line, []byte{'\n'}))
		switch {
		case err != nil:
		case e.Kind == KindSync:
			err = ErrSyncProof
		case e.Kind.InPolicyPass() || e.Kind.InRequestPass():
			err = ErrInboxKind
		default:
			p.Items = append(p.Items, e)
			continue
		}
		p.Lines = append(p.Lines, LineRefusal{Line: n, Why: err})
	}
	return p, nil
}
