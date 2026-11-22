package ca

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const otherLease = "ffeeddccbbaa99887766554433221100"

type relaySetup struct {
	clock  *fakeClock
	now    func() time.Time
	co     *fakeCoordinator
	key    ssh.Signer
	revs   Revocations
	spends Spends
	signed atomic.Int32
	obs    Observer
}

type slowRevocations struct {
	clock *fakeClock
	d     time.Duration
	after func()
}

func (s slowRevocations) Revoked(context.Context, policydoc.Doc, agentdoc.Ask, time.Time) (bool, error) {
	s.clock.add(s.d)
	if s.after != nil {
		s.after()
	}
	return false, nil
}

type steppingClock struct {
	mu   sync.Mutex
	t    time.Time
	step time.Duration
}

func (c *steppingClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.t
	c.t = c.t.Add(c.step)
	return t
}

func (c *steppingClock) set(t time.Time, step time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t, c.step = t, step
}

type refusingChain struct{ Chain }

func (refusingChain) Advance(context.Context, time.Time) (bool, error) {
	return false, fmt.Errorf("the store refused the head: %w", policydoc.ErrChain)
}

func newRelaySetup(t *testing.T, jobs ...*fakeJob) *relaySetup {
	t.Helper()
	clock := &fakeClock{t: epoch}
	return &relaySetup{clock: clock, co: newFakeCoordinator(t, clock, jobs...), key: signerN(relayKey), revs: revokedIf(false)}
}

func (s *relaySetup) start(t *testing.T) *Relay {
	t.Helper()
	now := s.clock.now
	if s.now != nil {
		now = s.now
	}
	remote, err := DialRemote(s.co.service, tenant, s.key, now)
	if err != nil {
		t.Fatal(err)
	}
	remote.WithObserver(s.obs)
	store := followerstore.New(filepath.Join(t.TempDir(), "head"))
	if err := store.WriteAnchor(t.Context(), s.co.anchor()); err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t)
	f, err := policydoc.NewFollower(t.Context(), v, remote.Fetch, store)
	if err != nil {
		t.Fatal(err)
	}
	if s.spends == nil {
		s.spends = openSpends(t)
	}
	r, err := NewRelay(RelayConfig{Remote: remote, Chain: f, Now: now, Log: quiet, Observer: s.obs, Judge: Config{
		Tenant: tenant, Key: countingSigner{signerN(caKey), &s.signed}, Verifier: v, Revocations: s.revs, Spends: s.spends,
	}})
	if err != nil {
		t.Fatal(err)
	}
	r.jitter = func() float64 { return 0 }
	return r
}

func askN(n int) agentdoc.Ask {
	a := baseAsk()
	a.ID = askID[:24] + fmt.Sprintf("%08x", n)
	return a
}

func TestRelaySignsNothingWithoutTheLease(t *testing.T) {
	for _, row := range []struct {
		name   string
		edit   func(s *relaySetup)
		polls  int
		signed int32
	}{
		{"another CA holds the lease", func(s *relaySetup) { s.co.takeLease(otherLease) }, 0, 0},
		{"55 s pass in the Poll with no renewal", func(s *relaySetup) {
			s.co.onPoll = func(*fakeCoordinator) { s.clock.add(55 * time.Second) }
		}, 1, 0},
		{"55 s pass in the judge before the signature", func(s *relaySetup) {
			s.revs = slowRevocations{clock: s.clock, d: 55 * time.Second}
		}, 1, 0},
		{"another CA takes the lease before the first post", func(s *relaySetup) {
			s.co.onPost = func(c *fakeCoordinator) { c.takeLease(otherLease) }
		}, 1, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t, askJob(t, askN(1)), askJob(t, askN(2)))
			row.edit(s)
			err := s.start(t).step(t.Context())
			v := s.co.view()
			if !errors.Is(err, errNoLease) || v.polls != row.polls || s.signed.Load() != row.signed || len(v.certs) != 0 {
				t.Errorf("step = %v with %d polls, %d signatures and %d certificates recorded; want %v, %d, %d and none", err, v.polls, s.signed.Load(), len(v.certs), errNoLease, row.polls, row.signed)
			}
		})
	}
}

func TestRelayPostsTheCertificateUnderTheHeadThatJudgedIt(t *testing.T) {
	for _, row := range []struct {
		name     string
		edit     func(t *testing.T, s *relaySetup)
		want     error
		versions []uint64
	}{
		{"the head that the follower holds", func(*testing.T, *relaySetup) {}, nil, []uint64{1}},
		{"a head published during the Poll", func(t *testing.T, s *relaySetup) {
			s.co.onPoll = func(c *fakeCoordinator) {
				c.onPoll = nil
				if err := c.publish(headDoc()); err != nil {
					t.Error(err)
				}
			}
		}, nil, []uint64{2}},
		{"a head that the coordinator names and does not serve", func(_ *testing.T, s *relaySetup) {
			s.co.pollHead = &headRef{2, "sha256:" + strings.Repeat("0", 64)}
		}, errHeadBehind, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t, askJob(t, askN(1)))
			r := s.start(t)
			row.edit(t, s)
			err := r.step(t.Context())
			if v := s.co.view(); !errors.Is(err, row.want) || fmt.Sprint(v.versions) != fmt.Sprint(row.versions) {
				t.Errorf("step = %v with certificates under versions %v; want %v and %v", err, v.versions, row.want, row.versions)
			}
		})
	}
}

func TestRelayRepostsALagRefusalWithOneSignatureInAll(t *testing.T) {
	s := newRelaySetup(t, askJob(t, askN(1)))
	r := s.start(t)
	s.co.onPost = func(c *fakeCoordinator) {
		c.onPost = nil
		if err := c.publish(headDoc()); err != nil {
			t.Error(err)
		}
	}
	if err := r.step(t.Context()); !errors.Is(err, errOpenJobs) {
		t.Fatalf("the first step = %v; want %v", err, errOpenJobs)
	}
	if err := r.step(t.Context()); err != nil {
		t.Fatalf("the second step = %v", err)
	}
	v := s.co.view()
	if want := "[invalid_argument accepted]"; fmt.Sprint(v.posts) != want || fmt.Sprint(v.versions) != "[2]" || s.signed.Load() != 1 {
		t.Errorf("posts %v, certificates under versions %v and %d signatures; want %s, [2] and 1", v.posts, v.versions, s.signed.Load(), want)
	}
}

func TestRelayWaitsUntilEveryJobIsAnswered(t *testing.T) {
	for _, row := range []struct {
		name  string
		edit  func(s *relaySetup)
		wait  time.Duration
		certs int
	}{
		{"a batch that answers its job", func(*relaySetup) {}, 0, 1},
		{"a job that gets no verdict", func(s *relaySetup) { s.revs = failingRevocations{} }, time.Second, 0},
		{"a job whose key is not the SHA-256 of its payload", func(s *relaySetup) {
			s.co.jobs[0].job.Key = "sha256:" + strings.Repeat("0", 64)
		}, time.Second, 0},
		{"a token that the coordinator refuses", func(s *relaySetup) { s.key = signerN(strayKey) }, time.Minute, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t, askJob(t, askN(1)))
			row.edit(s)
			r := s.start(t)
			failed := 0
			err := r.step(t.Context())
			if wait, v := r.wait(err, &failed), s.co.view(); wait != row.wait || len(v.certs) != row.certs {
				t.Errorf("step = %v, which waits %v with %d certificates recorded; want %v and %d", err, wait, len(v.certs), row.wait, row.certs)
			}
		})
	}
}

func TestRelayRenewsTheLeaseEvery20SecondsWhileTheLoopIsAlive(t *testing.T) {
	for _, row := range []struct {
		name   string
		beats  bool
		leases int
		held   bool
	}{
		{"a loop that ends an iteration at each wait", true, 5, true},
		{"a loop that is stuck", false, 2, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t)
			r := s.start(t)
			if _, err := r.advance(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.lease.beat(s.clock.now())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var waits []time.Duration
			r.sleep = func(ctx context.Context, d time.Duration) error {
				waits = append(waits, d)
				s.clock.add(d)
				if row.beats {
					r.lease.beat(s.clock.now())
				}
				if len(waits) == 5 {
					cancel()
				}
				return ctx.Err()
			}
			r.renew(ctx)
			if v, held := s.co.view(), r.lease.held(s.clock.now()); v.leases != row.leases || held != row.held || fmt.Sprint(waits) != "[20s 20s 20s 20s 20s]" {
				t.Errorf("the renewer took %d leases and holds the lease at the end: %v, with waits %v; want %d, %v and 20 s each", v.leases, held, waits, row.leases, row.held)
			}
		})
	}
}

func TestRelayKeepsTheLeaseThroughABatchLongerThanTheLoopsHeartbeat(t *testing.T) {
	s := newRelaySetup(t)
	for i := 1; i <= 5; i++ {
		s.co.jobs = append(s.co.jobs, askJob(t, askN(i)))
	}
	var r *Relay
	s.revs = slowRevocations{clock: s.clock, d: 20 * time.Second, after: func() { r.renewOnce(t.Context()) }}
	r = s.start(t)
	r.lease.beat(s.clock.now())
	err := r.step(t.Context())
	if v := s.co.view(); err != nil || len(v.certs) != 5 || s.signed.Load() != 5 {
		t.Errorf("step = %v with %d certificates recorded and %d signatures; want nil, 5 and 5", err, len(v.certs), s.signed.Load())
	}
}

func TestRelayLoopReturnsWhenTheFollowerRefusesItsChain(t *testing.T) {
	s := newRelaySetup(t)
	r := s.start(t)
	r.chain = refusingChain{r.chain}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	if err := r.loop(ctx); !errors.Is(err, policydoc.ErrChain) {
		t.Errorf("loop = %v; want an error that wraps %v", err, policydoc.ErrChain)
	}
}

func TestRelaySendsOneLeaseInASecond(t *testing.T) {
	for _, row := range []struct {
		name  string
		start time.Duration
		step  time.Duration
	}{
		{"2 takes with the clock still", 0, 0},
		{"a call whose token is issued in the second after the take's read", 900 * time.Millisecond, 100 * time.Millisecond},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newRelaySetup(t)
			clock := &steppingClock{t: epoch}
			s.now = clock.now
			r := s.start(t)
			if _, err := r.advance(t.Context()); err != nil {
				t.Fatal(err)
			}
			clock.set(epoch.Add(row.start), row.step)
			for i := range 2 {
				if err := r.lease.take(t.Context(), 0); err != nil {
					t.Fatalf("take %d = %v", i+1, err)
				}
			}
			if v := s.co.view(); v.leases != 1 {
				t.Errorf("the coordinator granted %d leases; want 1", v.leases)
			}
		})
	}
}

func TestReadTokensAreReusedFor240SecondsOfTheirLife(t *testing.T) {
	for _, row := range []struct {
		after time.Duration
		same  bool
	}{
		{239 * time.Second, true},
		{240 * time.Second, false},
		{-time.Second, false},
	} {
		at := epoch
		tokens := &readTokens{key: signerN(relayKey), now: func() time.Time { return at }, held: map[readTokenFor]readToken{}}
		aud, proc := tenant+" https://coordinator.example.test sha256:"+strings.Repeat("a", 64), "/tilism.access.ca.v1.CAService/Poll"
		first, err := tokens.sign(aud, proc, nil)
		if err != nil {
			t.Fatal(err)
		}
		at = epoch.Add(row.after)
		again, err := tokens.sign(aud, proc, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (first == again) != row.same {
			t.Errorf("a token asked for %v after the first is the same: %v; want %v", row.after, first == again, row.same)
		}
	}
}

func TestAKilledRelayPostsTheStoredCertificateThroughTheCoordinator(t *testing.T) {
	dir, scratch := t.TempDir(), scratchDir(t)
	job := askJob(t, baseAsk())
	first := strings.Fields(runChild(t, dir, scratch, job.job.GetAsk())[0])
	if len(first) != 4 || first[0] != Issued.String() {
		t.Fatalf("the killed run printed %q; want a certificate", first)
	}
	s := newRelaySetup(t, job)
	spends, err := OpenSpends(t.Context(), filepath.Join(dir, "spends"), epoch, quiet)
	if err != nil {
		t.Fatal(err)
	}
	s.spends = spends
	if err := s.start(t).step(t.Context()); err != nil {
		t.Fatalf("step = %v", err)
	}
	if v := s.co.view(); len(v.certs) != 1 || certTag(v.certs[0]) != first[3] || s.signed.Load() != 0 {
		t.Errorf("the coordinator recorded %d certificates and the relay made %d signatures; want the killed run's %s and none", len(v.certs), s.signed.Load(), first[3])
	}
}
