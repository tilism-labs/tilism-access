package apply

import (
	"bytes"
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Policy is the policy pass of a run: the policy files and the marker that sync staged, followed by the 1 reader of the
// policy chain. Every Pull calls it, so a rolled-back host follows too, since following only verifies and nothing signs on a
// rolled-back host.
func (s inboxSink) Policy(ctx context.Context, in hostspool.PolicyIn) (hostspool.PolicyOut, error) {
	return s.p.follow(ctx, in)
}

// follow hands the policy files of in to the follower and keeps the marker; only [policydoc.Follower] moves the head. A record
// that does not decode is an error and never "no record", since a host that read it so would follow a chain from any anchor.
// The marker is stored before anything follows and policy.json is written last, so a crash in between leaves sync asking again.
func (p *Pipeline) follow(ctx context.Context, in hostspool.PolicyIn) (hostspool.PolicyOut, error) {
	files, marker := splitPolicy(in.Items)
	if len(in.Items) == 0 && in.HeldOK {
		cur, _, err := p.cfg.Store.PolicyMarker(ctx)
		if err != nil {
			return hostspool.PolicyOut{}, err
		}
		if echoes(in.Held, cur) {
			return hostspool.PolicyOut{Held: in.Held, Keep: true}, nil
		}
	}
	store := p.cfg.Store.Follower()
	saved, ok, err := store.Load(ctx)
	if err != nil || !ok {
		return hostspool.PolicyOut{}, err
	}
	was, wasHash := headOf(saved)
	refused := 0
	if marker != nil && (marker.Version != was || marker.Hash != wasHash) {
		marker, refused = nil, 1
	}
	kept, err := p.keepMarker(ctx, saved, files, marker)
	if err != nil {
		return hostspool.PolicyOut{}, err
	}
	version, hash := was, wasHash
	if len(files) > 0 {
		version, hash = p.advance(ctx, saved, files, store)
		if err := p.at("policy-followed"); err != nil {
			return hostspool.PolicyOut{}, err
		}
	}
	if kept.Forked && version > was {
		kept.Forked = false
		if err := p.cfg.Store.SetPolicyMarker(ctx, kept); err != nil {
			return hostspool.PolicyOut{}, err
		}
	}
	return hostspool.PolicyOut{Keep: true, Refused: refused, Held: spool.PolicyHeld{Forked: kept.Forked, Gone: kept.Gone, Hash: hash, Head: kept.Head, Version: version}}, nil
}

func echoes(h spool.PolicyHeld, m state.PolicyMarker) bool {
	return h.Forked == m.Forked && h.Gone == m.Gone && h.Head == m.Head
}

func splitPolicy(items []wire.Envelope) (map[uint64]policydoc.Signed, *wire.Envelope) {
	files := map[uint64]policydoc.Signed{}
	var marker *wire.Envelope
	for i, e := range items {
		if e.Kind == wire.KindMarker {
			marker = &items[i]
		} else {
			files[e.Version] = policydoc.Signed{Doc: e.Object, Sigs: e.Sigs}
		}
	}
	return files, marker
}

// headOf is the version and hash that policy.json names for a record: the anchor's version with no hash while the record
// holds only the anchor, whose document sync has to send whole.
func headOf(saved policydoc.Saved) (version uint64, hash string) {
	if saved.Version == 0 {
		return saved.Anchor.Version, ""
	}
	return saved.Version, policydoc.Hash(saved.Signed.Doc)
}

// keepMarker stores the marker that this round leaves and returns it, forked when the round has a file for the held version
// that is not the head's own bytes. A fork ends only on such a file that is the head's own bytes or a head that moves past
// the held version, never on a marker or a missing file.
func (p *Pipeline) keepMarker(ctx context.Context, saved policydoc.Saved, files map[uint64]policydoc.Signed, m *wire.Envelope) (state.PolicyMarker, error) {
	cur, _, err := p.cfg.Store.PolicyMarker(ctx)
	if err != nil {
		return cur, err
	}
	next := cur
	if m != nil {
		next = state.PolicyMarker{Forked: cur.Forked, Head: m.Head, Gone: m.Gone}
	}
	if held, ok := files[saved.Version]; ok && saved.Version != 0 {
		next.Forked = !bytes.Equal(held.Doc, saved.Signed.Doc)
	}
	if next == cur {
		return cur, nil
	}
	if err := p.cfg.Store.SetPolicyMarker(ctx, next); err != nil {
		return cur, err
	}
	return next, p.at("policy-marked")
}

// advance gives the files to a follower of the host's record, and returns the version and hash that the record holds after.
// A refusal is danger and leaves the record as the follower saved it.
func (p *Pipeline) advance(ctx context.Context, saved policydoc.Saved, files map[uint64]policydoc.Signed, store policydoc.Store) (version uint64, hash string) {
	f, err := policydoc.NewFollower(ctx, p.cfg.Verifier, roundFetch(saved, files), store)
	if err != nil {
		p.danger(refusedPolicy(saved, err))
		return headOf(saved)
	}
	if _, err := f.Advance(ctx, p.mark); err != nil {
		p.danger(refusedPolicy(saved, err))
	}
	if head, ok := f.Held(); ok {
		return head.Doc().Version, head.Hash()
	}
	return headOf(saved)
}

func refusedPolicy(saved policydoc.Saved, err error) string {
	version, _ := headOf(saved)
	return fmt.Sprintf("the policy that sync delivered was refused, so this host follows no further than version %d: %v", version, err)
}

// roundFetch answers the follower as the coordinator would, from what sync spooled, and for the record's own head the head
// itself when the round has no file for it. The label of a file is sync's and nothing signs it, so a file under a wrong
// label is refused by the follower's own checks.
func roundFetch(saved policydoc.Saved, files map[uint64]policydoc.Signed) policydoc.Fetch {
	return func(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
		if s, ok := files[version]; ok {
			return s, true, nil
		}
		if saved.Version != 0 && version == saved.Version {
			return saved.Signed, true, nil
		}
		return policydoc.Signed{}, false, nil
	}
}
