// Package anchororder is the 1 rule for when a record that a store holds may be replaced: by a new policy anchor
// ([MayReplace]), and by the next head of the chain ([MaySave]). The owner's devices and the host both apply it, so that a
// stale writer on either cannot send a reader back behind keys that it has seen ousted.
package anchororder

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// MayReplace is nil when a may replace cur with a record of a and no head, and otherwise an error that wraps
// [policydoc.ErrChain]. a may not be below the version of cur's anchor or of its head, and at either version it must name
// the document that cur does. An anchor level with cur's anchor in version and hash must also be [SameAnchor].
func MayReplace(cur policydoc.Saved, a policydoc.Anchor) error {
	var why string
	switch {
	case a.Version < cur.Anchor.Version:
		why = fmt.Sprintf("below the record's anchor, which is version %d", cur.Anchor.Version)
	case a.Version < cur.Version:
		why = fmt.Sprintf("below the record's head, which is version %d", cur.Version)
	case a.Version == cur.Anchor.Version && a.Hash != cur.Anchor.Hash:
		why = "at the record's anchor's version, with another hash"
	case a.Version == cur.Version && a.Hash != policydoc.Hash(cur.Signed.Doc):
		why = "at the record's head's version, with another hash"
	case a.Version == cur.Anchor.Version && !SameAnchor(a, cur.Anchor):
		why = "at the record's anchor's version and hash, with other keys or another threshold"
	default:
		return nil
	}
	return fmt.Errorf("anchororder: the anchor is version %d, %s: %w", a.Version, why, policydoc.ErrChain)
}

// SameAnchor reports whether a and b are 1 anchor: the same version, hash and threshold, and the same keys in the same
// order, because a record keeps what it was given.
func SameAnchor(a, b policydoc.Anchor) bool {
	return a.Version == b.Version && a.Hash == b.Hash && a.Threshold == b.Threshold && slices.Equal(a.Keys, b.Keys)
}

// MaySave is nil when a save of next by a reader that holds the head at version held may replace cur, and otherwise an
// error that wraps [policydoc.ErrChain]. The record must be there (ok), its anchor must have next's version and hash, and
// its head must be at version held.
func MaySave(cur policydoc.Saved, ok bool, held uint64, next policydoc.Saved) error {
	switch {
	case !ok:
		return fmt.Errorf("anchororder: there is no record to replace: %w", policydoc.ErrChain)
	case cur.Anchor.Version != next.Anchor.Version || cur.Anchor.Hash != next.Anchor.Hash:
		return fmt.Errorf("anchororder: the record's anchor is version %d, not the %d that this reader follows: %w", cur.Anchor.Version, next.Anchor.Version, policydoc.ErrChain)
	case cur.Version != held:
		return fmt.Errorf("anchororder: the record's head is version %d, not the %d that this reader holds: %w", cur.Version, held, policydoc.ErrChain)
	}
	return nil
}
