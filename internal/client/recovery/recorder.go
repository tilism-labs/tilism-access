package recovery

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	// MaxSteps is the most versions that a [History] keeps in detail, which bounds the memory of the walk. A history past it
	// is cut, which makes the review offer more and never less ([History.Tainted]).
	MaxSteps = 4096
	// maxAdded is the most keys that the kept steps may have added between them, which a policy of many agents could reach in
	// far fewer than [MaxSteps] steps.
	maxAdded = 16384
	// maxWidens is the most widening lines that 1 step keeps. The rest are counted in [Step.MoreWidens].
	maxWidens = 64
)

type Signer struct {
	Line  string
	Label string
}

// Step is 1 version of the walk after the anchor: who signed it, the keys it added and removed, and what it widened. It
// holds no document.
type Step struct {
	Version uint64
	Signers []Signer
	Added   []Key
	// Removed are the keys that its predecessor held and the version does not. Over all kept steps they are bounded by the
	// anchor's keys and maxAdded.
	Removed []Key
	// Widens are the lines of [policy.Diff] that give more than the predecessor did, at most [maxWidens] of them. A version
	// that Diff can't describe has the 1 line that says so, because a change that can't be read is shown as a widening and
	// never as none.
	Widens     []string
	MoreWidens int
}

type recorder struct {
	saved   policydoc.Saved
	held    string
	prev    policydoc.Doc
	haveDoc bool
	base    []Key
	steps   []Step
	added   int
	addable int
	cut     bool
	heldOut *Step
}

var _ policydoc.Store = (*recorder)(nil)

func newRecorder(anchor policydoc.Anchor, held string) *recorder {
	return &recorder{saved: policydoc.Saved{Anchor: anchor}, held: held, addable: maxAdded}
}

func (r *recorder) Load(context.Context) (policydoc.Saved, bool, error) { return r.saved, true, nil }

// Save is the compare-and-save of [policydoc.Store]: it takes s only when the record's anchor is s's and its head is at
// version held, and otherwise changes nothing and wraps [policydoc.ErrChain]. A version with no signer or one that does not
// decode is a bug of the caller and is refused.
func (r *recorder) Save(_ context.Context, held uint64, s policydoc.Saved) error {
	switch {
	case s.Anchor.Version != r.saved.Anchor.Version || s.Anchor.Hash != r.saved.Anchor.Hash:
		return fmt.Errorf("recovery: the record's anchor is version %d, not the %d that this walk follows: %w", r.saved.Anchor.Version, s.Anchor.Version, policydoc.ErrChain)
	case r.saved.Version != held:
		return fmt.Errorf("recovery: the record's head is version %d, not the %d that this walk holds: %w", r.saved.Version, held, policydoc.ErrChain)
	case len(s.Signers) == 0:
		return fmt.Errorf("recovery: version %d has no signer: %w", s.Version, policydoc.ErrInvalid)
	}
	if err := r.note(s); err != nil {
		return err
	}
	r.saved = s
	return nil
}

// note keeps what s changed. The first version that is saved is the anchored one, the base that later versions are compared
// with, and no step.
func (r *recorder) note(s policydoc.Saved) error {
	if r.cut && r.haveDoc {
		return nil
	}
	draft, err := policydoc.ParseDraft(s.Signed.Doc)
	if err != nil {
		return fmt.Errorf("recovery: version %d: %w", s.Version, err)
	}
	doc := draft.DraftDoc()
	if !r.haveDoc {
		r.prev, r.haveDoc, r.base = doc, true, keysOf(doc)
		return nil
	}
	step := r.stepOf(s, doc)
	r.prev = doc
	if len(r.steps) >= MaxSteps || r.added+len(step.Added) > r.addable {
		// Which version took the key out is unknown from here on, so the head's own check is the only one left for it.
		r.cut, r.heldOut = true, nil
		return nil
	}
	r.steps = append(r.steps, step)
	r.added += len(step.Added)
	return nil
}

func (r *recorder) stepOf(s policydoc.Saved, doc policydoc.Doc) Step {
	step := Step{Version: s.Version}
	for _, line := range s.Signers {
		step.Signers = append(step.Signers, Signer{Line: line, Label: adminLabel(r.prev, line)})
	}
	before, after := keysOf(r.prev), keysOf(doc)
	had, has := idSet(before), idSet(after)
	for _, k := range after {
		if !had[k.id()] {
			step.Added = append(step.Added, k)
		}
	}
	for _, k := range before {
		if !has[k.id()] {
			step.Removed = append(step.Removed, k)
		}
	}
	step.Widens, step.MoreWidens = widenings(r.prev, doc)
	switch {
	case holdsAdmin(doc, r.held):
		r.heldOut = nil
	case holdsAdmin(r.prev, r.held):
		kept := step
		r.heldOut = &kept
	}
	return step
}

func holdsAdmin(doc policydoc.Doc, line string) bool {
	for _, k := range doc.AdminKeys.All() {
		if names.SameKey(k.Key, line) {
			return true
		}
	}
	return false
}

func widenings(prev, next policydoc.Doc) (lines []string, more int) {
	changes, err := policy.Diff(prev, next)
	if err != nil {
		return []string{"a change that this version of tilism can't describe: " + err.Error()}, 0
	}
	for _, c := range changes {
		if c.Gone || !c.Widens {
			continue
		}
		if len(lines) == maxWidens {
			more++
			continue
		}
		lines = append(lines, c.Words)
	}
	return lines, more
}
