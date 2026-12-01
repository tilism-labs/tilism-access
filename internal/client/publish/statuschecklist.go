package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// followerAnchor is the anchor that this device's follower started from, the oldest version that this device verified. A record
// that holds none is an error, because followHead has written one when none was there.
func followerAnchor(ctx context.Context, paths localstate.Paths) (policydoc.Anchor, error) {
	saved, ok, err := followerstore.New(filepath.Join(paths.Owner, localstate.FollowerFile)).Load(ctx)
	switch {
	case err != nil:
		return policydoc.Anchor{}, fmt.Errorf("the record of the policy chain: %w", err)
	case !ok:
		return policydoc.Anchor{}, errors.New("the record of the policy chain holds no anchor")
	}
	return saved.Anchor, nil
}

// checklist fills st.Restore with what the removals on the chain took away that is not set up again, and returns what the state
// keeps of it, or nil when nothing changed. A chain that can't be read to the head is an error, because a checklist that left a
// removal out would tell the owner that nothing is left to set up again.
func (p Publisher) checklist(ctx context.Context, f statusRead, st *Status) (*checklistKeep, error) {
	scan := removalScan{
		verifier: f.verifier, fetch: fetcher(f.service, f.tenant, f.read), anchor: f.anchor, tenant: f.tenant, head: f.parsed,
		now: p.Admin.Now(), cached: f.walked,
	}
	walk, moved, err := scan.walk(ctx)
	if err != nil {
		return nil, fmt.Errorf("what the removals on the policy chain took away could not be read: %w", err)
	}
	states := map[string]State{}
	for _, l := range st.Servers {
		if l.Listed {
			states[l.Name] = l.State
		}
	}
	took := takenItemsOf(walk.Items)
	dismissed, cleared := took.withServerClears(f.dismissed, states, walk.Version)
	st.Restore = restoreOf(took, f.parsed.Doc(), dismissed)
	keep, over := checklistKeepOf(f.walked, walk, moved, cleared, f.dismissed, keys.MaxWalkedItems)
	if over {
		from := f.anchor.Version
		if f.walked != nil {
			from = f.walked.Version
		}
		say(p.Admin.Err, "tilism: the removals on the policy chain left %d things to set up again, more than the %d that this device keeps between runs, so every tilism status walks the chain again from version %d, and a server that took the change is cleared only while it runs the head.\n",
			len(walk.Items), keys.MaxWalkedItems, from)
	}
	return keep, nil
}

type checklistKeep struct {
	read    *keys.RemovalWalk
	walk    keys.RemovalWalk
	cleared []string
	what    []string
}

func checklistKeepOf(read *keys.RemovalWalk, walk keys.RemovalWalk, changed bool, cleared []string, dismissed []keys.Dismissal, maxItems int) (keep *checklistKeep, over bool) {
	if len(walk.Items) > maxItems {
		return nil, true
	}
	var what []string
	if changed {
		what = append(what, "the walk of the policy chain")
	}
	if len(cleared) > 0 {
		what = append(what, "the servers that took the change")
	}
	if slices.ContainsFunc(dismissed, func(d keys.Dismissal) bool { return !walk.Owes(d) }) {
		what = append(what, "the dismissals that no item needs")
	}
	if len(what) == 0 {
		return nil, false
	}
	return &checklistKeep{read: read, walk: walk, cleared: cleared, what: what}, false
}

// apply writes k in s only while s holds the walk that the checklist read, because a state that holds another was written by a
// status that ran meanwhile. The walk, the dismissals and their pruning go in 1 write, because a dismissal that the walk owes
// no more would be owed again by an older walk.
func (k checklistKeep) apply(s *keys.State) bool {
	if !s.RemovalWalk.Equal(k.read) {
		return false
	}
	changed := s.KeepRemovalWalk(k.walk)
	for _, name := range k.cleared {
		changed = s.Dismiss(keys.RestoreServers, name, k.walk.Version) || changed
	}
	return s.DropUnowedDismissals(k.walk) || changed
}
