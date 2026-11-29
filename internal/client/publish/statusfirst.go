package publish

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore/anchororder"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Unlearned is a device that stored no head and could not learn what the coordination service holds for version 1 of its
// account. CannotVerify is true only for a signature that this device could not check to a verdict.
type Unlearned struct {
	CannotVerify bool
	Reason       string
}

// reasonClip is how many bytes of a cause [Unlearned.Reason] carries, more than [canon.Quote]'s clip, because the cause
// of a refusal is how the owner tells a service that is down from a document that is wrong.
const reasonClip = 256

// statusFirst answers for a device that stored no head. It reads version 1 once under the owner lock that the caller holds, so
// that the account that st names and the answer come from 1 read of the state, and it changes no file of the owner state.
func (p Publisher) statusFirst(ctx context.Context, paths localstate.Paths, s *keys.State, st *Status) error {
	service, err := s.Service()
	if err != nil {
		return err
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	first, err := p.firstOnService(ctx, paths, service, *s, readKey.Read)
	switch {
	case err != nil:
		return err
	case first.unlearned != nil:
		st.unlearn(*first.unlearned)
		return nil
	case first.entry == nil:
		st.Info = []string{noPolicyYet}
		return nil
	}
	if st.Head, err = newHead(first.head.Doc(), first.head.Hash()); err != nil {
		return err
	}
	st.Notes = []string{fmt.Sprintf("The coordination service holds version 1 of your policy (%s), which this device has not recorded. Run tilism publish to record it.", first.head.Hash())}
	return nil
}

// serviceFirst is the service's version 1 for a device with no head, and the zero value when it holds none. unlearned is set
// for an answer that this device could not trust, with callErr set when the call itself failed.
type serviceFirst struct {
	entry     *commonv1.Entry
	head      policydoc.Parsed
	unlearned *Unlearned
	callErr   error
}

// firstOnService is the 1 read of version 1 for a device with no head, which `status` and `publish` both call, so that no second
// walk trusts a document that the first refuses. Only the service's answer that it holds no version 1 means no policy; a failed
// call, a refused token and a refused version 1 are all [Unlearned].
func (p Publisher) firstOnService(ctx context.Context, paths localstate.Paths, service *svc.Service, s keys.State, read coordinator.Signer) (serviceFirst, error) {
	entry, ok, err := coordinator.GetPolicy(ctx, service, s.Tenant, read, 1)
	switch {
	case err != nil:
		return serviceFirst{unlearned: &Unlearned{Reason: "The coordination service could not be asked for version 1 of your policy: " + quoteCause(err)}, callErr: err}, nil
	case !ok:
		return serviceFirst{}, nil
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return serviceFirst{}, err
	}
	served := policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()}
	head, doc, err := firstHead(ctx, v, s, served, p.Admin.Now())
	switch {
	case errors.Is(err, policydoc.ErrExpired):
		return serviceFirst{}, fmt.Errorf("the coordination service holds version 1 of your policy, which expired at %s, and this device has recorded no head to renew it from", expiryOf(doc))
	case err != nil:
		return serviceFirst{unlearned: &Unlearned{CannotVerify: errors.Is(err, sshsig.ErrCannotVerify), Reason: "Version 1 of your policy, as the coordination service serves it, could not be checked: " + quoteCause(err)}}, nil
	}
	return serviceFirst{entry: entry, head: head}, nil
}

// firstHead is the served version 1 as a device with no stored head trusts it: anchored on this device's keys at its hash and
// held in memory, so that nothing is recorded. A document of another tenant than s's is [policydoc.ErrChain].
func firstHead(ctx context.Context, v sigdoc.Verifier, s keys.State, served policydoc.Signed, now time.Time) (policydoc.Parsed, policydoc.Doc, error) {
	store := &memoryStore{saved: policydoc.Saved{Anchor: s.FirstAnchor(policydoc.Hash(served.Doc))}}
	f, err := advanceOver(ctx, v, store, map[uint64]policydoc.Signed{1: served}, now)
	if err != nil {
		return policydoc.Parsed{}, policydoc.Doc{}, err
	}
	draft, err := policydoc.ParseDraft(served.Doc)
	if err != nil {
		return policydoc.Parsed{}, policydoc.Doc{}, err
	}
	doc := draft.DraftDoc()
	if doc.Tenant != s.Tenant {
		return policydoc.Parsed{}, doc, fmt.Errorf("the policy is for the tenant %s, and this device's account is %s: %w", canon.Quote([]byte(doc.Tenant)), s.Tenant, policydoc.ErrChain)
	}
	head, _, err := f.Head(now)
	return head, doc, err
}

func (st *Status) unlearn(u Unlearned) {
	st.Unlearned, st.Notes = &u, []string{u.Reason}
}

func quoteCause(err error) string { return canon.QuoteUpTo([]byte(err.Error()), reasonClip) }

// memoryStore is a [policydoc.Store] in memory, for a follower whose record is not kept. Its Save makes the compare of
// [anchororder.MaySave], the 1 compare that every store makes.
type memoryStore struct{ saved policydoc.Saved }

var _ policydoc.Store = (*memoryStore)(nil)

func (m *memoryStore) Load(context.Context) (policydoc.Saved, bool, error) { return m.saved, true, nil }

func (m *memoryStore) Save(_ context.Context, held uint64, next policydoc.Saved) error {
	if err := anchororder.MaySave(m.saved, true, held, next); err != nil {
		return err
	}
	m.saved = next
	return nil
}
