package keys

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// MaxWalkedItems is the most items that a [RemovalWalk] holds, [maxChecklistItems]. A walk that would hold more is not kept.
const MaxWalkedItems = maxChecklistItems

// RemovalWalk is what `tilism status` keeps of its walk of the policy chain, so that the next call walks only the versions after
// Version. A resume walks from Version to the head that the follower verified, which refuses a cache of another fork
// ([policydoc.ErrChain]).
type RemovalWalk struct {
	AnchorVersion uint64       `json:"anchor_version"`
	AnchorHash    string       `json:"anchor_hash"`
	Version       uint64       `json:"version"`
	Hash          string       `json:"hash"`
	Signers       []string     `json:"signers"`
	Items         []WalkedItem `json:"items,omitempty"`
}

// WalkedItem is 1 item of the checklist that a removal took: its ID and Name, and the version of the newest removal that
// took it, which a dismissal must reach to hide it ([Dismissal]).
type WalkedItem struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Version uint64 `json:"version"`
}

// KeepRemovalWalk makes w the walk that s keeps ([State.RemovalWalk]) and reports whether that changed s. The caller saves.
func (s *State) KeepRemovalWalk(w RemovalWalk) bool {
	if s.RemovalWalk.Equal(&w) {
		return false
	}
	s.RemovalWalk = &w
	return true
}

func (w *RemovalWalk) Equal(o *RemovalWalk) bool {
	if w == nil || o == nil {
		return w == o
	}
	return w.AnchorVersion == o.AnchorVersion && w.AnchorHash == o.AnchorHash && w.Version == o.Version && w.Hash == o.Hash &&
		slices.Equal(w.Signers, o.Signers) && slices.Equal(w.Items, o.Items)
}

// Owes reports whether d still hides something that w names: w holds an item of d's id and name, or d is of a version above
// w's, whose removals w has not walked yet.
func (w RemovalWalk) Owes(d Dismissal) bool {
	return d.Version > w.Version || slices.ContainsFunc(w.Items, func(it WalkedItem) bool { return it.ID == d.ID && it.Name == d.Name })
}

// DropUnowedDismissals drops each dismissal of s that w does not owe ([RemovalWalk.Owes]) and reports whether it dropped one.
// The caller keeps w in the same write, because a dismissal that w owes no more would hide an item again if an older walk came
// back.
func (s *State) DropUnowedDismissals(w RemovalWalk) bool {
	n := len(s.Dismissed)
	s.Dismissed = slices.DeleteFunc(s.Dismissed, func(d Dismissal) bool { return !w.Owes(d) })
	if len(s.Dismissed) == 0 {
		s.Dismissed = nil
	}
	return len(s.Dismissed) != n
}

func (w RemovalWalk) validate() error {
	switch {
	case w.AnchorVersion == 0 || w.Version < w.AnchorVersion:
		return fmt.Errorf("it walked to version %d from the anchor at version %d", w.Version, w.AnchorVersion)
	case !names.ValidPreviousHash(w.AnchorHash) || !names.ValidPreviousHash(w.Hash):
		return errors.New("it names a hash that is no document's")
	case len(w.Signers) == 0 || len(w.Signers) > bundle.MaxAdminKeys:
		return fmt.Errorf("it names %d signers, and a version has between 1 and %d", len(w.Signers), bundle.MaxAdminKeys)
	case len(w.Items) > MaxWalkedItems:
		return fmt.Errorf("it holds %d items, and at most %d are kept", len(w.Items), MaxWalkedItems)
	}
	for _, line := range w.Signers {
		if _, err := names.KeyLine(line); err != nil {
			return fmt.Errorf("a signer: %w", err)
		}
	}
	for i, it := range w.Items {
		switch err := CheckRestoreItem(it.ID, it.Name); {
		case err != nil:
			return fmt.Errorf("an item: %w", err)
		case it.Version <= w.AnchorVersion || it.Version > w.Version:
			return fmt.Errorf("the item %s %q was taken at version %d, which is not after the anchor's %d and up to the walk's %d", it.ID, it.Name, it.Version, w.AnchorVersion, w.Version)
		case slices.ContainsFunc(w.Items[:i], func(o WalkedItem) bool { return o.ID == it.ID && o.Name == it.Name }):
			return fmt.Errorf("it holds the item %s %q twice", it.ID, it.Name)
		}
	}
	return nil
}
