package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// removalStore is the [policydoc.Store] of a chain scan that keeps only the items that each admin-key removal took
// ([takenItems]). It judges no item while walking, because the clearing test runs against the head alone ([restoreOf]), except a
// server item, which goes at the first version that no longer lists its server.
type removalStore struct {
	saved policydoc.Saved
	prev  policydoc.Doc
	took  takenItems
}

var _ policydoc.Store = (*removalStore)(nil)

func (s *removalStore) Load(context.Context) (policydoc.Saved, bool, error) {
	return s.saved, true, nil
}

// Save is the compare-and-save of [policydoc.Store]: it takes next only when the anchor is the scan's and the held version is
// the one that the scan saved last. The follower verified next before it saved it.
func (s *removalStore) Save(_ context.Context, held uint64, next policydoc.Saved) error {
	switch {
	case next.Anchor.Version != s.saved.Anchor.Version || next.Anchor.Hash != s.saved.Anchor.Hash:
		return fmt.Errorf("the scan's anchor is version %d, not the %d that this save names: %w", s.saved.Anchor.Version, next.Anchor.Version, policydoc.ErrChain)
	case s.saved.Version != held:
		return fmt.Errorf("the scan holds version %d, not the %d that this save follows: %w", s.saved.Version, held, policydoc.ErrChain)
	}
	draft, err := policydoc.ParseDraft(next.Signed.Doc)
	if err != nil {
		return fmt.Errorf("version %d: %w", next.Version, err)
	}
	s.note(draft.DraftDoc())
	s.saved = next
	return nil
}

// note deletes the server items whose server doc does not list, and takes the items of doc when doc dropped an admin key. The
// version before the first that is noted is the policy that holds no key, so the anchored version is no removal.
func (s *removalStore) note(doc policydoc.Doc) {
	s.took.dropUnlisted(doc)
	if removedAdminKey(s.prev, doc) {
		s.took.take(keyRemoval{change: doc, before: s.prev})
	}
	s.prev = doc
}

// removalScan reads the policy chain from this device's anchor to the head that it follows, for what the admin-key removals
// took. It verifies every version as a follower does and reads none past head, so that a publish that lands during the scan
// can't lengthen it.
type removalScan struct {
	verifier sigdoc.Verifier
	fetch    policydoc.Fetch
	anchor   policydoc.Anchor
	tenant   string
	head     policydoc.Parsed
	now      time.Time
	cached   *keys.RemovalWalk
}

// walk is the walk from the anchor to head with what its removals took, and moved is false when cached is already the walk of
// head, which is returned with no fetch. A fetch failure is returned as it is with the cache kept, and any other resume failure
// drops the cache and walks from the anchor. Both walks refuse with [policydoc.ErrChain] a chain that ends on other bytes than
// head's.
func (c removalScan) walk(ctx context.Context) (walk keys.RemovalWalk, moved bool, err error) {
	c.fetch = fetchFailures(upToVersion(c.fetch, c.head.Doc().Version))
	if c.cached != nil {
		walk, moved, err = c.resume(ctx)
		var fe *fetchFailed
		if err == nil || errors.As(err, &fe) {
			return walk, moved, err
		}
	}
	store := &removalStore{saved: policydoc.Saved{Anchor: c.anchor}, took: takenItems{}}
	end, err := join.FollowFrom(ctx, c.verifier, c.fetch, store, c.anchor, c.tenant, c.now)
	return c.finish(store, end, err)
}

var errOtherAnchor = errors.New("the cached walk began at another anchor than the one this device follows from")

// resume scans from the cached walk: the cached version is fetched, held to its hash and verified again under the signers that
// the cache names, so the cache is the document that was verified. A cached version that is not an ancestor of head fails with
// [policydoc.ErrChain].
func (c removalScan) resume(ctx context.Context) (keys.RemovalWalk, bool, error) {
	w, head := *c.cached, c.head
	switch {
	case w.AnchorVersion != c.anchor.Version || w.AnchorHash != c.anchor.Hash:
		return keys.RemovalWalk{}, false, errOtherAnchor
	case w.Version > head.Doc().Version || (w.Version == head.Doc().Version && w.Hash != head.Hash()):
		return keys.RemovalWalk{}, false, fmt.Errorf("the cached walk ends at version %d, which is not the chain's, whose head is version %d: %w", w.Version, head.Doc().Version, policydoc.ErrChain)
	case w.Version == head.Doc().Version:
		return w, false, nil
	}
	signed, ok, err := c.fetch(ctx, w.Version)
	switch {
	case err != nil:
		return keys.RemovalWalk{}, false, err
	case !ok || policydoc.Hash(signed.Doc) != w.Hash:
		return keys.RemovalWalk{}, false, fmt.Errorf("the coordinator does not serve the cached version %d as the document that was walked: %w", w.Version, policydoc.ErrChain)
	}
	draft, err := policydoc.ParseDraft(signed.Doc)
	if err != nil {
		return keys.RemovalWalk{}, false, err
	}
	store := &removalStore{
		saved: policydoc.Saved{Anchor: c.anchor, Version: w.Version, Signed: signed, Signers: w.Signers},
		prev:  draft.DraftDoc(), took: takenItemsOf(w.Items),
	}
	end, err := join.Walk(ctx, c.verifier, answering(w.Version, signed, c.fetch), store, c.tenant, c.now)
	return c.finish(store, end, err)
}

// finish ends both walks, and end must be the bytes of c.head. The returned walk may hold more than [keys.MaxWalkedItems]
// items, for the checklist to judge and the state to keep ([checklistKeepOf]).
func (c removalScan) finish(store *removalStore, end policydoc.Parsed, err error) (keys.RemovalWalk, bool, error) {
	switch {
	case err != nil:
		return keys.RemovalWalk{}, false, err
	case !bytes.Equal(end.Bytes(), c.head.Bytes()):
		return keys.RemovalWalk{}, false, fmt.Errorf("the chain from the anchor ends on another policy than the head that this device follows, which is version %d: %w", c.head.Doc().Version, policydoc.ErrChain)
	}
	return keys.RemovalWalk{
		AnchorVersion: c.anchor.Version, AnchorHash: c.anchor.Hash, Version: c.head.Doc().Version, Hash: c.head.Hash(),
		Signers: store.saved.Signers, Items: store.took.items(),
	}, true, nil
}

// fetchFailed is a failure of a scan's fetch, which says nothing of the cached walk.
type fetchFailed struct{ err error }

func (e *fetchFailed) Error() string { return e.err.Error() }
func (e *fetchFailed) Unwrap() error { return e.err }

func fetchFailures(fetch policydoc.Fetch) policydoc.Fetch {
	return func(ctx context.Context, v uint64) (policydoc.Signed, bool, error) {
		signed, ok, err := fetch(ctx, v)
		if err != nil {
			return policydoc.Signed{}, false, &fetchFailed{err}
		}
		return signed, ok, nil
	}
}

func upToVersion(fetch policydoc.Fetch, version uint64) policydoc.Fetch {
	return func(ctx context.Context, v uint64) (policydoc.Signed, bool, error) {
		if v > version {
			return policydoc.Signed{}, false, nil
		}
		return fetch(ctx, v)
	}
}

// answering is fetch that answers version with known, so that a follower that confirms the version it starts from does not
// fetch it twice.
func answering(version uint64, known policydoc.Signed, fetch policydoc.Fetch) policydoc.Fetch {
	return func(ctx context.Context, v uint64) (policydoc.Signed, bool, error) {
		if v == version {
			return known, true, nil
		}
		return fetch(ctx, v)
	}
}
