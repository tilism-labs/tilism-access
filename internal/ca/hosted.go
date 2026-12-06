package ca

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// Session is the judge's config, with the tenant's current key as its Key, and the chain that follows the tenant's head from
// the anchor that made the key current. [Relay] sets Heads, RelayKey and Hosted itself and wraps the key so that it signs
// only under the lease.
type Session struct {
	Config Config
	Chain  Chain
}

// Tenant is the hosted CA's store of 1 tenant. The relay calls it from its loop alone, never concurrently.
type Tenant interface {
	// Session is the session of the tenant's current key, and nil while the hosted CA holds none. It returns the same pointer
	// for as long as the key is the same, so that the relay makes its judge once for each key.
	Session(ctx context.Context) (*Session, error)
	// HeadNamed is told the version of the tenant's stored head, as Poll names it, and tries to make the pending key
	// current only when the version differs from the one it last tried. It reports whether the current key changed, and an
	// error is a try that gave no verdict.
	HeadNamed(ctx context.Context, version uint64) (promoted bool, err error)
}

// Binder makes the key of 1 bind job and answers it with the binding. It returns [ErrBindRefused] for a job that the hosted
// CA refuses, and any other error for one that got no verdict, which stays open.
type Binder interface {
	Bind(ctx context.Context, job *cav1.BindJob, now time.Time) (*commonv1.Entry, error)
}

// ErrBindRefused is a bind job that the hosted CA refuses with REFUSAL_INVALID, the only refusal of a bind job.
var ErrBindRefused = errors.New("ca: the bind job is refused")

const (
	ReleaseNoKey = "no_current_key"
	// ReleaseHead is a tenant whose stored head names another routine CA than the current key, so that this CA holds no
	// head that names the key.
	ReleaseHead = "head_names_another_key"
	// ReleaseChain is a tenant whose head chain this CA's follower refuses, such as one whose coordinator promoted a key of
	// its own and was then restored.
	ReleaseChain = "chain_refused"
)

// HostedObserver is an [Observer] that also counts the asks that a hosted relay releases without a judge.
type HostedObserver interface {
	Observer
	Released(why string)
}

type releases interface{ Released(why string) }

type nopReleases struct{}

func (nopReleases) Released(string) {}

// HostedConfig is what the relay of 1 hosted tenant is made of. Every field but Observer is required.
type HostedConfig struct {
	Remote   *Remote
	Tenant   Tenant
	Now      func() time.Time
	Log      *slog.Logger
	Observer HostedObserver
}

// NewHostedRelay is the relay of the hosted tenant that c describes. It leases and polls from its first step, even with no
// key yet, because the head that Poll names is what lets a pending key become current. It answers every ask with
// REFUSAL_RELEASED until it holds a current key and a verified head that names it.
func NewHostedRelay(c HostedConfig) (*Relay, error) {
	if c.Tenant == nil {
		return nil, errors.New("ca: a hosted relay needs a tenant")
	}
	r, err := newCore(c.Remote, c.Now, c.Log, c.Observer, true)
	if err != nil {
		return nil, err
	}
	r.hosted, r.stepper = c.Tenant, r.hostedStep
	if c.Observer != nil {
		r.hobs = c.Observer
	}
	return r, nil
}

// BindConfig is what the relay of the vendor tenant is made of. Every field but Observer is required.
type BindConfig struct {
	Remote   *Remote
	Binder   Binder
	Now      func() time.Time
	Log      *slog.Logger
	Observer Observer
}

func NewBindRelay(c BindConfig) (*Relay, error) {
	if c.Binder == nil {
		return nil, errors.New("ca: a bind relay needs a binder")
	}
	r, err := newCore(c.Remote, c.Now, c.Log, c.Observer, true)
	if err != nil {
		return nil, err
	}
	r.binder, r.stepper = c.Binder, r.bindStep
	return r, nil
}

func (r *Relay) bindStep(ctx context.Context) error {
	if err := r.lease.take(ctx, renewEvery); err != nil {
		return err
	}
	resp, err := r.remote.poll(ctx, r.leaseID)
	if err != nil {
		return r.lease.lostOn(err)
	}
	return r.bindAll(ctx, resp.GetJobs())
}

// bindAll answers each bind job in order and posts its result at once. A job that is no bind job, gets no verdict or whose
// post fails stays open and is reported by [errOpenJobs], and a lease that is not held or is reported lost ends the batch.
func (r *Relay) bindAll(ctx context.Context, jobs []*cav1.Job) error {
	open := 0
	for _, job := range jobs {
		r.lease.beat(r.now())
		bind := job.GetBind()
		if bind == nil {
			open++
			continue
		}
		now := r.now()
		if !r.lease.held(now) {
			return errNoLease
		}
		req := &cav1.PostResultRequest{LeaseId: r.leaseID, Key: job.GetKey()}
		entry, err := r.binder.Bind(ctx, bind, now)
		switch {
		case errors.Is(err, ErrBindRefused):
			req.Result = &cav1.PostResultRequest_Refusal{Refusal: ownerv1.Refusal_REFUSAL_INVALID}
		case err != nil:
			open++
			r.log.Warn("a bind job gets no verdict", slog.String("error", err.Error()))
			continue
		default:
			req.Result = &cav1.PostResultRequest_Binding{Binding: entry}
		}
		if err := r.remote.post(ctx, req); err != nil {
			if err = r.lease.lostOn(err); errors.Is(err, errNoLease) {
				return err
			}
			open++
			r.log.Warn("a binding is not posted", slog.String("error", err.Error()))
			continue
		}
		r.log.Info("a bind job is answered", slog.Bool("refused", entry == nil))
	}
	if open > 0 {
		return fmt.Errorf("%w: %d of %d", errOpenJobs, open, len(jobs))
	}
	return nil
}

// hostedStep is 1 batch of a hosted tenant. Its asks are judged only when the hosted CA holds a current key and a chain
// that reaches the head that Poll names, and are otherwise released, which the agent sees as a refusal and not as
// `unavailable`. Any other chain failure, such as a failed fetch, is an error, so that the asks wait.
func (r *Relay) hostedStep(ctx context.Context) error {
	if err := r.syncSession(ctx); err != nil {
		return err
	}
	head, why, err := r.hostedAdvance(ctx)
	if err != nil {
		return err
	}
	if err := r.lease.take(ctx, renewEvery); err != nil {
		return err
	}
	resp, err := r.remote.poll(ctx, r.leaseID)
	if err != nil {
		return r.lease.lostOn(err)
	}
	named := headRef{resp.GetPolicyVersion(), resp.GetPolicyHash()}
	if named.version != 0 && r.tryPending(ctx, named) {
		if err := r.syncSession(ctx); err != nil {
			return err
		}
		if head, why, err = r.hostedAdvance(ctx); err != nil {
			return err
		}
	}
	if why == "" && named != head {
		if head, why, err = r.hostedAdvance(ctx); err != nil {
			return err
		}
		if why == "" && named != head {
			return fmt.Errorf("%w: it names version %d and this CA holds %d", errHeadBehind, named.version, head.version)
		}
	}
	if why != "" {
		return r.answerWith(ctx, resp.GetJobs(), r.release(why))
	}
	return r.answer(ctx, resp.GetJobs())
}

func (r *Relay) syncSession(ctx context.Context) error {
	s, err := r.hosted.Session(ctx)
	if err != nil {
		return fmt.Errorf("ca: the tenant's current key: %w", err)
	}
	if s == r.session {
		return nil
	}
	if s == nil {
		r.session, r.judge, r.chain = nil, nil, nil
		return nil
	}
	cfg := s.Config
	cfg.Hosted = true
	j, err := r.judgeFor(cfg, s.Chain)
	if err != nil {
		return err
	}
	r.session, r.judge, r.chain = s, j, s.Chain
	return nil
}

// hostedAdvance advances the session's chain and tells the leaser the head. why is "" when the asks may be judged, and
// otherwise why they are released: no session, a chain that this CA refuses ([policydoc.ErrChain]), or a stored head that
// names another key. Any other failure is the error, and the asks wait.
func (r *Relay) hostedAdvance(ctx context.Context) (head headRef, why string, err error) {
	if r.session == nil {
		r.lease.setHead(headRef{})
		return headRef{}, ReleaseNoKey, nil
	}
	head, err = r.advance(ctx)
	switch {
	case errors.Is(err, policydoc.ErrChain):
		r.lease.setHead(headRef{})
		r.log.Warn("the tenant's chain is refused, and its asks are released", slog.String("error", err.Error()))
		return headRef{}, ReleaseChain, nil
	case err != nil && r.storedHeadNamesAnotherKey(ctx):
		r.lease.setHead(headRef{})
		return headRef{}, ReleaseHead, nil
	}
	return head, "", err
}

// storedHeadNamesAnotherKey reads the coordinator's stored head without verifying it, because the refusal it leads to is
// unsigned and grants nothing. It returns false when it cannot tell, and a head that does not decode names no key.
func (r *Relay) storedHeadNamesAnotherKey(ctx context.Context) bool {
	signed, ok, err := r.remote.FetchHead(ctx)
	if err != nil || !ok {
		return false
	}
	draft, err := policydoc.ParseDraft(signed.Doc)
	return err != nil || !names.LineIsKey(draft.DraftDoc().RoutineCA, r.session.Config.Key.PublicKey())
}

// tryPending lets the store try the tenant's pending key under the head that Poll names. A try that gave no verdict is
// logged and left for the next Poll, and does not hold back the batch's asks.
func (r *Relay) tryPending(ctx context.Context, named headRef) bool {
	promoted, err := r.hosted.HeadNamed(ctx, named.version)
	if err != nil {
		r.log.Warn("the pending key is not tried", slog.String("error", err.Error()))
		return false
	}
	return promoted
}

// release is the verdict of a tenant whose asks the hosted CA may not judge: REFUSAL_RELEASED, which is unsigned and so
// grants nothing, with no head, because none judged it.
func (r *Relay) release(why string) verdict {
	return func(context.Context, *cav1.AskJob, time.Time) (Result, error) {
		r.hobs.Released(why)
		return refused(ownerv1.Refusal_REFUSAL_RELEASED), nil
	}
}
