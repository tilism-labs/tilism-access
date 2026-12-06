package ca

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/retry"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
)

const (
	renewEvery = 20 * time.Second
	// leaseHeld is how long after the send time of its last Lease that succeeded the CA counts the lease as its own. The
	// coordinator holds it 60 s from the Lease's arrival, which is after its send, so the CA stops signing before a second
	// CA can take the lease.
	leaseHeld = 55 * time.Second
	// loopAlive is how long after a loop iteration ends the renewer still renews the lease. It exceeds 1 healthy
	// iteration, a Poll of up to 35 s, and is less than [leaseHeld], so that a stopped loop lets the lease lapse for
	// another CA.
	loopAlive = 40 * time.Second
	// unauthenticatedWait is the wait after the coordinator refuses the relay's token, which no retry soon puts right.
	unauthenticatedWait = time.Minute
)

var (
	errNoLease    = errors.New("ca: the lease is not this CA's")
	errHeadBehind = errors.New("ca: the coordinator's head is not the one this CA verified")
	// errOpenJobs is a batch that left a job without a posted result, which the next Poll returns at once.
	errOpenJobs = errors.New("ca: a job of the batch has no posted result")
)

type Chain interface {
	Heads
	Advance(ctx context.Context, now time.Time) (more bool, err error)
}

type RelayConfig struct {
	Remote *Remote
	// Chain is the follower over Remote's Fetch. Only the relay's loop uses it, since a follower is not safe for
	// concurrent use.
	Chain Chain
	// Judge is the judge's config. [NewRelay] sets its Heads to Chain and its RelayKey to Remote's key, so that the judge
	// reads the head the loop advanced and checks the key that signs the calls.
	Judge Config
	// Now is the clock, and it must keep the monotonic reading, as [time.Now] does, because the relay decides whether it
	// holds the lease by subtracting 2 of its readings. Don't pass it through [time.Time.UTC], [time.Time.Round] or
	// [time.Unix].
	Now func() time.Time
	Log *slog.Logger
	// Observer counts the verdicts and the lease, and may be nil. Remote's and Records' own observers count the calls and the
	// record passes.
	Observer Observer
}

// Relay is the routine CA's client of CAService: under the tenant's lease it polls the coordinator for ask jobs, judges
// each, and posts the result.
type Relay struct {
	remote  *Remote
	chain   Chain
	judge   *Judge
	leaseID string
	lease   leaser
	obs     Observer
	log     *slog.Logger
	// stepper is the relay's 1 batch: [Relay.step] for a customer's CA, and the hosted CA's steps for the vendor tenant
	// and each tenant it hosts.
	stepper func(ctx context.Context) error
	// hosted, session, binder and hobs belong to the hosted CA's steps and are nil for the others.
	hosted  Tenant
	session *Session
	binder  Binder
	hobs    releases
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	jitter  func() float64
}

// newCore is the part common to every relay: a lease ID of 16 random bytes kept for its life, so that a restarted CA gets
// the lease only once its last one has lapsed, and the leaser over it. headless is whether the leaser may send a Lease that
// reports no head, which only the hosted CA's relays may.
func newCore(remote *Remote, now func() time.Time, log *slog.Logger, obs Observer, headless bool) (*Relay, error) {
	if remote == nil || now == nil || log == nil {
		return nil, errors.New("ca: a relay needs a remote, a clock and a logger")
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("ca: the lease ID: %w", err)
	}
	r := &Relay{remote: remote, leaseID: hex.EncodeToString(id), obs: observerOr(obs), log: log, hobs: nopReleases{},
		now: now, sleep: retry.Sleep, jitter: retry.RandomFraction}
	r.lease = leaser{remote: remote, id: r.leaseID, now: now, obs: r.obs, log: log, headless: headless}
	r.stepper = r.step
	return r, nil
}

// NewRelay is the relay of c. The judge signs through [leasedSigner], so that no signature is made once the lease has
// lapsed, however long the judge took to get there.
func NewRelay(c RelayConfig) (*Relay, error) {
	if c.Chain == nil || c.Judge.Key == nil {
		return nil, errors.New("ca: a relay needs a chain and a CA key")
	}
	r, err := newCore(c.Remote, c.Now, c.Log, c.Observer, false)
	if err != nil {
		return nil, err
	}
	j, err := r.judgeFor(c.Judge, c.Chain)
	if err != nil {
		return nil, err
	}
	r.chain, r.judge = c.Chain, j
	return r, nil
}

func (r *Relay) judgeFor(cfg Config, chain Chain) (*Judge, error) {
	cfg.Heads, cfg.RelayKey = chain, r.remote.relayKey
	cfg.Key = leasedSigner{Signer: cfg.Key, lease: &r.lease, now: r.now}
	return New(cfg)
}

// Run relays until ctx ends, and returns nil then. A failure waits [retry.Backoff], or [unauthenticatedWait] for a token
// the coordinator refuses, and a follower that refuses its chain ([policydoc.ErrChain]) never works again, so Run returns
// that error and the lease lapses.
func (r *Relay) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	r.lease.beat(r.now())
	var wg sync.WaitGroup
	wg.Go(func() { r.renew(ctx) })
	err := r.loop(ctx)
	cancel()
	wg.Wait()
	return err
}

// renew takes the lease every [renewEvery], but only while the loop is alive: a stuck loop holds the tenant's only
// lease and signs nothing, so it lets the lease lapse for a standby CA.
func (r *Relay) renew(ctx context.Context) {
	for ctx.Err() == nil {
		r.renewOnce(ctx)
		if r.sleep(ctx, renewEvery) != nil {
			return
		}
	}
}

func (r *Relay) renewOnce(ctx context.Context) {
	if r.lease.looping(r.now()) {
		_ = r.lease.take(ctx, 0) // a failure is the loop's to wait out, and the lease lapses on its own
	}
}

// loop runs steps until ctx ends, returning nil, or a step fails with [policydoc.ErrChain], which it returns. Each step
// that returns, and each job that [answer] finishes, is a beat of the renewer's heartbeat.
func (r *Relay) loop(ctx context.Context) error {
	failed, logged := 0, ""
	for {
		err := r.stepper(ctx)
		r.lease.beat(r.now())
		if ctx.Err() != nil {
			return nil //nolint:nilerr // a step that ends with its context ending is the clean stop, whatever it returned
		}
		if errors.Is(err, policydoc.ErrChain) {
			return err
		}
		wait := r.wait(err, &failed)
		logged = r.note(logged, err)
		if wait > 0 && r.sleep(ctx, wait) != nil {
			return nil //nolint:nilerr // the only error of a sleep is its context ending, which is the clean stop
		}
	}
}

func (r *Relay) wait(err error, failed *int) time.Duration {
	switch {
	case err == nil:
		*failed = 0
		return 0
	case connect.CodeOf(err) == connect.CodeUnauthenticated:
		*failed = 0
		return unauthenticatedWait
	}
	*failed++
	return retry.Backoff(*failed, r.jitter())
}

func (r *Relay) note(logged string, err error) string {
	switch {
	case err == nil && logged != "":
		r.log.Info("the relay works again")
		return ""
	case err == nil || err.Error() == logged:
		return logged
	}
	r.log.Warn("the relay waits", slog.String("error", err.Error()))
	return err.Error()
}

// step is 1 batch: it advances the chain, takes the lease unless it renewed it in the last [renewEvery], and polls. If the
// head that Poll names still differs after another advance it judges nothing, because every post would be refused as lag
// or stand as a wrong refusal.
func (r *Relay) step(ctx context.Context) error {
	head, err := r.advance(ctx)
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
	if named := (headRef{resp.GetPolicyVersion(), resp.GetPolicyHash()}); named != head {
		if head, err = r.advance(ctx); err != nil {
			return err
		}
		if named != head {
			return fmt.Errorf("%w: it names version %d and this CA holds %d", errHeadBehind, named.version, head.version)
		}
	}
	return r.answer(ctx, resp.GetJobs())
}

func (r *Relay) advance(ctx context.Context) (headRef, error) {
	for {
		more, err := r.chain.Advance(ctx, r.now())
		if err != nil {
			return headRef{}, fmt.Errorf("ca: advance the policy: %w", err)
		}
		if !more {
			break
		}
	}
	p, ok, err := r.chain.Head(r.now())
	switch {
	case err != nil:
		return headRef{}, fmt.Errorf("ca: the policy head: %w", err)
	case !ok:
		return headRef{}, errors.New("ca: the follower holds no head")
	}
	head := headRef{p.Doc().Version, p.Hash()}
	r.lease.setHead(head)
	return head, nil
}

// answer judges each ask job in order and posts its result at once, and a job whose key is not the SHA-256 of its payload,
// that gets no verdict, or whose post fails stays open and is reported by [errOpenJobs]. A failed post is not retried,
// because the next Poll offers the job again and check 4 answers with the stored certificate. A lease that is not held when
// the job is judged or signed, or that a call reports lost, ends the batch.
func (r *Relay) answer(ctx context.Context, jobs []*cav1.Job) error {
	return r.answerWith(ctx, jobs, r.judge.Judge)
}

type verdict func(ctx context.Context, job *cav1.AskJob, now time.Time) (Result, error)

func (r *Relay) answerWith(ctx context.Context, jobs []*cav1.Job, decide verdict) error {
	open := 0
	for _, job := range jobs {
		// A job that finished is progress, which a stuck loop never makes, so a long batch keeps the renewer going.
		r.lease.beat(r.now())
		ask := job.GetAsk()
		if ask == nil || job.GetKey() != jobKey(ask.GetAsk().GetPayload()) {
			open++
			continue
		}
		now := r.now()
		if !r.lease.held(now) {
			return errNoLease
		}
		res, err := decide(ctx, ask, now)
		if errors.Is(err, errNoLease) {
			return err
		}
		if err != nil {
			open++
			r.log.Warn("a job gets no verdict", slog.String("error", err.Error()))
			continue
		}
		r.obs.Judged(res.Outcome)
		if err := r.remote.post(ctx, postOf(r.leaseID, job.GetKey(), res)); err != nil {
			if err = r.lease.lostOn(err); errors.Is(err, errNoLease) {
				return err
			}
			open++
			r.log.Warn("a result is not posted", slog.String("outcome", res.Outcome.String()), slog.String("error", err.Error()))
			continue
		}
		r.log.Info("a job is answered", slog.String("outcome", res.Outcome.String()), slog.String("refusal", res.Refusal.String()))
	}
	if open > 0 {
		return fmt.Errorf("%w: %d of %d", errOpenJobs, open, len(jobs))
	}
	return nil
}

func jobKey(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// postOf is the PostResult of res for the job key. A certificate carries the head that judged it, which the coordinator
// checks it under, and a refusal carries it as advice.
func postOf(leaseID, key string, res Result) *cav1.PostResultRequest {
	req := &cav1.PostResultRequest{LeaseId: leaseID, Key: key}
	if res.Cert != nil {
		req.Result = &cav1.PostResultRequest_Cert{Cert: res.Cert}
	} else {
		req.Result = &cav1.PostResultRequest_Refusal{Refusal: res.Refusal}
	}
	if res.Version != 0 {
		req.PolicyVersion, req.PolicyHash = &res.Version, &res.Hash
	}
	return req
}

type headRef struct {
	version uint64
	hash    string
}

// leaser holds the CA's view of the tenant's lease. The loop and the renewer both use it, and it is safe for concurrent
// use.
type leaser struct {
	remote *Remote
	id     string
	now    func() time.Time
	obs    Observer
	log    *slog.Logger
	// headless lets the leaser send a Lease that names no head, for a relay that holds none: the vendor tenant's, which has
	// no policy, and a hosted tenant's before the hosted CA has verified one.
	headless bool

	// send serialises the Leases, so that 2 never go out with 1 body in 1 second, which would be 1 call token and a
	// replay to the coordinator.
	send sync.Mutex
	// mu guards the fields below, and is never held across a call.
	mu    sync.Mutex
	head  headRef
	sent  time.Time
	tried time.Time
	err   error
	lost  bool
	beats time.Time
}

// leasedSigner signs only while the lease is the CA's at the moment of the signature, and otherwise returns [errNoLease].
// The judge reads revocations and the spend store before it signs, which can take longer than the margin between
// [leaseHeld] and the coordinator's 60 s, so a check made before the judge cannot stand for this one.
type leasedSigner struct {
	Signer
	lease *leaser
	now   func() time.Time
}

func (s leasedSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	if !s.lease.held(s.now()) {
		return nil, errNoLease
	}
	return s.Signer.Sign(random, data)
}

func (l *leaser) beat(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.beats = now
}

func (l *leaser) looping(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	age := now.Sub(l.beats)
	return !l.beats.IsZero() && age >= 0 && age < loopAlive
}

func (l *leaser) setHead(h headRef) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.head = h
}

func (l *leaser) held(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	age := now.Sub(l.sent)
	return !l.sent.IsZero() && age >= 0 && age < leaseHeld
}

// take sends a Lease unless one sent less than fresh ago succeeded, or one's call returned in the same second of the clock,
// whose answer it returns again, so that 2 Leases never share a call token. Before [leaser.setHead] gives a head it sends
// nothing.
func (l *leaser) take(ctx context.Context, fresh time.Duration) error {
	l.send.Lock()
	defer l.send.Unlock()
	now := l.now()
	l.mu.Lock()
	head, recent, repeat, last := l.head, !l.sent.IsZero() && now.Sub(l.sent) >= 0 && now.Sub(l.sent) < fresh, now.Unix() == l.tried.Unix(), l.err
	l.mu.Unlock()
	switch {
	case head.version == 0 && !l.headless:
		return errors.New("ca: no policy head to lease under")
	case recent:
		return nil
	case repeat:
		return last
	}
	req := &cav1.LeaseRequest{LeaseId: l.id}
	if head.version != 0 {
		req.PolicyVersion, req.PolicyHash = &head.version, &head.hash
	}
	err := l.remote.lease(ctx, req)
	returned := l.now()
	l.mu.Lock()
	l.tried, l.err = returned, err
	var held time.Duration
	if err == nil {
		held = l.heldUntil(now)
		l.sent, l.lost = now, false
	}
	l.mu.Unlock()
	l.report(held)
	return l.lostOn(err)
}

// heldUntil is how long the CA held the lease, from the send of the last Lease that succeeded to now, at most
// [leaseHeld], and 0 while the lease is not held. The caller holds l.mu.
func (l *leaser) heldUntil(now time.Time) time.Duration {
	if l.sent.IsZero() {
		return 0
	}
	return min(max(now.Sub(l.sent), 0), leaseHeld)
}

func (l *leaser) report(d time.Duration) {
	if d > 0 {
		l.obs.LeaseHeld(d)
	}
}

// lostOn returns err, and for a failed_precondition, which the coordinator gives any call under a lease that is not live,
// marks the lease lost, reports and logs the loss once, and returns [errNoLease] wrapping it.
func (l *leaser) lostOn(err error) error {
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		return err
	}
	l.mu.Lock()
	first, held := !l.lost, l.heldUntil(l.now())
	l.sent, l.lost = time.Time{}, true
	l.mu.Unlock()
	l.report(held)
	if first {
		l.log.Error("the coordinator gives the lease to another CA, and this CA signs nothing until it is granted again")
	}
	return fmt.Errorf("%w: %w", errNoLease, err)
}
