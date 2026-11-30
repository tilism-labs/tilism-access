// Package recovery is the review that `tilism key revoke` runs before it drops a lost device's key: it walks the policy chain to the head and shows the owner
// the keys that only the lost key's versions added. Nothing here reads a signature; who signed a version comes from the follower's own verification.
package recovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// ErrNoKeyList is the answer for a key that has no key list in what the coordination service gave. Every admin key signs its
// list when the first policy is published, so the caller reads it as a service that withholds the list, and refuses.
var ErrNoKeyList = join.ErrNoKeyList

// ErrHeldRemoved is the refusal of a walk whose head no longer holds the key that the walk is for as an admin key. Nothing can
// be signed from that key, so no recovery from it is possible.
var ErrHeldRemoved = errors.New("recovery: the head policy no longer holds this device's admin key")

// History is what a walk from an anchor to the head found: the versions after the anchor, kept in detail up to [MaxSteps].
type History struct {
	Anchor, Head uint64
	Held         Signer
	// Steps are the versions after the anchor, oldest first. Cut says that there were more of them than were kept, which
	// leaves nothing to tell who added a key.
	Steps []Step
	Cut   bool

	base     map[string]bool
	head     []Key
	recovery map[string]bool
}

// Walk is the history from the newest key list that held signed to the head, and that head. With followed, the walk fetches
// nothing past its version and must end on followed's bytes, else [policydoc.ErrChain]; with followed nil it ends on the
// newest head that the service serves. A head that does not hold held as an admin key is [ErrHeldRemoved], and no key list of
// held is [ErrNoKeyList].
func Walk(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, lists []*commonv1.Entry, held ssh.PublicKey, tenant string, followed *policydoc.Parsed, now time.Time) (History, policydoc.Parsed, error) {
	if followed != nil {
		fetch = upTo(fetch, followed.Doc().Version)
	}
	anchor, err := join.AnchorFromKeyList(ctx, v, lists, held, tenant, fetch)
	if err != nil {
		return History{}, policydoc.Parsed{}, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(held)))
	rec := newRecorder(anchor, line)
	head, err := join.FollowFrom(ctx, v, fetch, rec, anchor, tenant, now)
	if err != nil {
		return History{}, policydoc.Parsed{}, err
	}
	if followed != nil && !bytes.Equal(head.Bytes(), followed.Bytes()) {
		return History{}, policydoc.Parsed{}, fmt.Errorf("recovery: the walk from the key list ends on another policy than the head that this device follows, which is version %d: %w", followed.Doc().Version, policydoc.ErrChain)
	}
	doc := head.Doc()
	if !holdsAdmin(doc, line) {
		return History{}, policydoc.Parsed{}, fmt.Errorf("%w: %s", ErrHeldRemoved, rec.whoRemovedHeld())
	}
	return rec.history(anchor, doc), head, nil
}

func upTo(fetch policydoc.Fetch, version uint64) policydoc.Fetch {
	return func(ctx context.Context, v uint64) (policydoc.Signed, bool, error) {
		if v > version {
			return policydoc.Signed{}, false, nil
		}
		return fetch(ctx, v)
	}
}

func (r *recorder) history(anchor policydoc.Anchor, head policydoc.Doc) History {
	return History{
		Anchor: anchor.Version, Head: head.Version, Held: Signer{Line: r.held, Label: adminLabel(head, r.held)},
		Steps: r.steps, Cut: r.cut, base: idSet(r.base), head: keysOf(head), recovery: recoveryIDs(head),
	}
}

func (r *recorder) whoRemovedHeld() string {
	if r.heldOut == nil {
		return fmt.Sprintf("the version that did is past the first %d after the anchor, which are all that the review keeps", MaxSteps)
	}
	labels := make([]string, 0, len(r.heldOut.Signers))
	for _, s := range r.heldOut.Signers {
		labels = append(labels, canon.Quote([]byte(s.Label)))
	}
	return fmt.Sprintf("version %d took it out, signed by %s", r.heldOut.Version, strings.Join(labels, ", "))
}

// Tainted are the keys that the head holds and that only the lost key's versions added: a step is tainted when every signer is
// the lost key or an admin key that is tainted already, and a key that the owner's side holds or adds is not tainted. A cut
// history gives every key that the head holds and the anchor lacks.
func (h History) Tainted(lost string) []Key {
	lostID := Key{Kind: Admin, Line: lost}.id()
	tainted := h.cutTaint()
	if !h.Cut {
		tainted = h.fold(lostID).tainted
	}
	var out []Key
	for _, k := range h.head {
		if tainted[k.id()] && k.id() != lostID && secretOf(k.Line) != secretOf(h.Held.Line) {
			out = append(out, k)
		}
	}
	return out
}

func (h History) cutTaint() map[string]bool {
	tainted := map[string]bool{}
	for _, k := range h.head {
		tainted[k.id()] = !h.base[k.id()]
	}
	return tainted
}

type folded struct {
	tainted map[string]bool
	// signed are the steps that the lost key or a tainted key signed, alone or beside others, which the review lists the
	// widenings of: the owner decides which of them count.
	signed []Step
}

// fold goes over the kept steps, oldest first. It is the 1 place that decides which steps are the lost key's and which keys
// they added.
func (h History) fold(lostID string) folded {
	clean := make(map[string]bool, len(h.base))
	maps.Copy(clean, h.base)
	out := folded{tainted: map[string]bool{}}
	for _, st := range h.Steps {
		alone, signed := true, false
		for _, s := range st.Signers {
			if id := (Key{Kind: Admin, Line: s.Line}).id(); id == lostID || out.tainted[id] {
				signed = true
			} else {
				alone = false
			}
		}
		if signed {
			out.signed = append(out.signed, st)
		}
		for _, k := range st.Added {
			switch id := k.id(); {
			case !alone:
				delete(out.tainted, id)
				clean[id] = true
			case !clean[id]:
				out.tainted[id] = true
			}
		}
		if !alone {
			for _, k := range st.Removed {
				delete(clean, k.id())
			}
		}
	}
	return out
}
