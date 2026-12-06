package cahosted

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Observer is what the hosted CA reports for a metrics sink to count; every method returns at once and is safe for concurrent
// use. No label is a tenant or text of the coordinator, so that a coordinator that makes tenants cannot make series.
type Observer interface {
	ca.HostedObserver
	// Bound is 1 bind job that the hosted CA answered: refused is true for a refusal with REFUSAL_INVALID.
	Bound(refused bool)
	// Evicted is a pending key that a bind job destroyed because the hosted CA held [MaxPending] of them.
	Evicted()
	// Expired is n pending keys that lived [PendingLife] and were destroyed.
	Expired(n int)
	// Tried is 1 try to make a pending key current: result is [TriedPromoted], [TriedNone] for a head that names it under no
	// step, or [TriedFailed] for a try that gave no verdict.
	Tried(result string)
}

const (
	TriedPromoted = "promoted"
	TriedNone     = "none"
	TriedFailed   = "failed"
)

type nopObserver struct{}

func (nopObserver) Judged(ca.Outcome)         {}
func (nopObserver) Called(string, string)     {}
func (nopObserver) RecordPass(ca.Pass, error) {}
func (nopObserver) LeaseHeld(time.Duration)   {}
func (nopObserver) Released(string)           {}
func (nopObserver) Bound(bool)                {}
func (nopObserver) Evicted()                  {}
func (nopObserver) Expired(int)               {}
func (nopObserver) Tried(string)              {}

func obsOr(o Observer) Observer {
	if o == nil {
		return nopObserver{}
	}
	return o
}

// tenantRun is the store of 1 tenant as that tenant's relay uses it. The relay's loop is its only caller.
type tenantRun struct {
	tenant   string
	store    *Store
	remote   *ca.Remote
	fetch    policydoc.Fetch
	verifier sigdoc.Verifier
	vendor   ssh.PublicKey
	now      func() time.Time
	log      *slog.Logger
	obs      Observer

	session *ca.Session
	key     string
}

var _ ca.Tenant = (*tenantRun)(nil)

// Session is the session of the tenant's current key, made once for each key: its spend store, the follower over its record,
// and the revocation records, all under the key's own directory or the tenant's own calls.
func (t *tenantRun) Session(ctx context.Context) (*ca.Session, error) {
	cur, ok := t.store.Current(t.tenant)
	switch {
	case !ok:
		t.session, t.key = nil, ""
		return nil, nil
	case t.session != nil && t.key == cur.ID:
		return t.session, nil
	}
	spends, err := ca.OpenSpends(ctx, cur.SpendsDir(), t.now(), t.log)
	if err != nil {
		return nil, err
	}
	chain, err := policydoc.NewFollower(ctx, t.verifier, t.fetch, followerstore.New(cur.HeadFile()))
	if err != nil {
		return nil, fmt.Errorf("the record of the key's chain: %w", err)
	}
	t.session, t.key = &ca.Session{
		Config: ca.Config{
			Tenant: t.tenant, Key: cur.Signer, Verifier: t.verifier, Spends: spends,
			Revocations: ca.NewRecords(t.remote, t.verifier, t.log).WithObserver(t.obs),
		},
		Chain: chain,
	}, cur.ID
	return t.session, nil
}

// HeadNamed tries the tenant's pending key by [Find] when version is not the one it was last tried at, and promotes a key
// that a head makes current ([Store.Promote]). A try that finds no document is remembered, and one that gave no verdict
// is not, so that the next Poll tries again.
func (t *tenantRun) HeadNamed(ctx context.Context, version uint64) (bool, error) {
	p, ok := t.store.Pending(t.tenant, t.now())
	if !ok || p.Tried == version {
		return false, nil
	}
	want := Want{Anchor: p.Anchor, Key: p.Signer.PublicKey(), Relay: t.vendor}
	anchor, found, err := Find(ctx, t.verifier, t.fetch, want, version, t.now())
	if err != nil {
		t.obs.Tried(TriedFailed)
		return false, err
	}
	if !found {
		t.obs.Tried(TriedNone)
		return false, ignoreGone(t.store.NoteTried(t.tenant, p.ID, version))
	}
	switch err := t.store.Promote(ctx, t.tenant, p.ID, anchor); {
	case errors.Is(err, ErrFull):
		// Promote destroyed the pending key, so the tenant holds no usable key and nothing is left to try.
		t.obs.Tried(TriedFailed)
		return false, nil
	case err != nil:
		return false, ignoreGone(err)
	}
	t.obs.Tried(TriedPromoted)
	return true, nil
}

// ignoreGone is nil for a key that another bind job replaced while the try ran, which leaves nothing to record.
func ignoreGone(err error) error {
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}
