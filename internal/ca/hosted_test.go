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

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func hostedDoc(key int) policydoc.Doc {
	d := headDoc()
	d.RoutineCA, d.RoutineCAOperator = keyLine(key), ""
	d.CAHost = policydoc.CAHost{Name: names.HostedCAHost, RelayKey: keyLine(relayKey)}
	// A vendor-run CA gets no envelope grant.
	d.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 1800})
	return d
}

func (c *fakeCoordinator) anchorAt(version uint64) policydoc.Anchor {
	c.mu.Lock()
	defer c.mu.Unlock()
	return policydoc.Anchor{Keys: []string{keyLine(adminKey)}, Threshold: 1, Version: version, Hash: policydoc.Hash(c.docs[version-1].Doc)}
}

func (c *fakeCoordinator) result(i int) *cav1.PostResultRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.jobs[i].result
}

type unverifiedChain struct{ Chain }

func (unverifiedChain) Advance(context.Context, time.Time) (bool, error) {
	return false, fmt.Errorf("version 3 is not signed by a key that this CA trusts: %w", sshsig.ErrUntrustedKey)
}

type stubTenant struct {
	session *Session
	next    *Session
	told    []uint64
}

func (s *stubTenant) Session(context.Context) (*Session, error) { return s.session, nil }

func (s *stubTenant) HeadNamed(_ context.Context, version uint64) (bool, error) {
	s.told = append(s.told, version)
	if s.next == nil {
		return false, nil
	}
	s.session, s.next = s.next, nil
	return true, nil
}

type releaseCount struct {
	NopObserver
	mu  sync.Mutex
	got map[string]int
}

func (r *releaseCount) Released(why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.got == nil {
		r.got = map[string]int{}
	}
	r.got[why]++
}

type hostedFixture struct {
	co     *fakeCoordinator
	signed atomic.Int32
	obs    *releaseCount
}

func newHostedFixture(t *testing.T, headKey int, jobs ...*fakeJob) *hostedFixture {
	t.Helper()
	clock := &fakeClock{t: epoch}
	f := &hostedFixture{co: newFakeCoordinator(t, clock, jobs...), obs: &releaseCount{}}
	if err := f.co.publish(hostedDoc(headKey)); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *hostedFixture) session(t *testing.T) *Session {
	t.Helper()
	remote, err := DialRemote(f.co.service, tenant, signerN(relayKey), f.co.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	store := followerstore.New(filepath.Join(t.TempDir(), "head"))
	if err := store.WriteAnchor(t.Context(), f.co.anchorAt(2)); err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t)
	chain, err := policydoc.NewFollower(t.Context(), v, remote.Fetch, store)
	if err != nil {
		t.Fatal(err)
	}
	return &Session{
		Config: Config{Tenant: tenant, Key: countingSigner{signerN(caKey), &f.signed}, Verifier: v, Revocations: revokedIf(false), Spends: openSpends(t)},
		Chain:  chain,
	}
}

func (f *hostedFixture) relay(t *testing.T, tn Tenant) *Relay {
	t.Helper()
	remote, err := DialRemote(f.co.service, tenant, signerN(relayKey), f.co.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewHostedRelay(HostedConfig{Remote: remote, Tenant: tn, Now: f.co.clock.now, Log: quiet, Observer: f.obs})
	if err != nil {
		t.Fatal(err)
	}
	r.jitter = func() float64 { return 0 }
	return r
}

func TestHostedRelayJudgesOnlyUnderACurrentKeyAndAHeadThatNamesIt(t *testing.T) {
	for _, row := range []struct {
		name        string
		headKey     int
		session     func(f *hostedFixture, t *testing.T) *Session
		released    string
		waits       bool
		leaseNoHead bool
		signed      int32
	}{
		{"no current key", caKey, func(*hostedFixture, *testing.T) *Session { return nil }, ReleaseNoKey, false, true, 0},
		{"a chain that this CA refuses", caKey, func(f *hostedFixture, t *testing.T) *Session {
			s := f.session(t)
			s.Chain = refusingChain{s.Chain}
			return s
		}, ReleaseChain, false, true, 0},
		{"a head that this CA cannot verify and that names another key", strayKey, func(f *hostedFixture, t *testing.T) *Session {
			s := f.session(t)
			s.Chain = unverifiedChain{s.Chain}
			return s
		}, ReleaseHead, false, true, 0},
		{"a head that this CA cannot verify and that names its key", caKey, func(f *hostedFixture, t *testing.T) *Session {
			s := f.session(t)
			s.Chain = unverifiedChain{s.Chain}
			return s
		}, "", true, true, 0},
		{"a head that names another key", strayKey, (*hostedFixture).session, "", false, false, 0},
		{"a head that names the CA's key", caKey, (*hostedFixture).session, "", false, false, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newHostedFixture(t, row.headKey, askJob(t, askN(1)))
			r := f.relay(t, &stubTenant{session: row.session(f, t)})
			err := r.stepper(t.Context())
			res := f.co.result(0)
			if row.waits {
				if err == nil || res != nil {
					t.Errorf("step = %v with result %v; want an error and an ask that is open", err, res)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantRefused := row.released != "" || row.headKey != caKey
			if (res.GetRefusal() == ownerv1.Refusal_REFUSAL_RELEASED) != wantRefused || (res.GetCert() != nil) == wantRefused {
				t.Errorf("the ask got refusal %v and a certificate of %d bytes; want it released: %v", res.GetRefusal(), len(res.GetCert()), wantRefused)
			}
			if got := f.obs.got[row.released]; row.released != "" && got != 1 {
				t.Errorf("released for %q %d times, want 1", row.released, got)
			}
			f.co.mu.Lock()
			noHead := f.co.leaseReq[0].PolicyVersion == nil
			f.co.mu.Unlock()
			if noHead != row.leaseNoHead || f.signed.Load() != row.signed {
				t.Errorf("the lease named no head: %v, and %d signatures; want %v and %d", noHead, f.signed.Load(), row.leaseNoHead, row.signed)
			}
		})
	}
}

func TestHostedRelayTriesAPendingKeyUnderTheHeadThatPollNamesAndJudgesUnderTheKeyThatBecameCurrent(t *testing.T) {
	f := newHostedFixture(t, caKey, askJob(t, askN(1)))
	tn := &stubTenant{next: f.session(t)}
	if err := f.relay(t, tn).stepper(t.Context()); err != nil {
		t.Fatal(err)
	}
	if res := f.co.result(0); res.GetCert() == nil || len(tn.told) != 1 || tn.told[0] != 2 {
		t.Errorf("the ask got refusal %v and %d certificate bytes, and the store was told %v; want a certificate and [2]", res.GetRefusal(), len(res.GetCert()), tn.told)
	}
}

type stubBinder struct{ err error }

func (b stubBinder) Bind(context.Context, *cav1.BindJob, time.Time) (*commonv1.Entry, error) {
	if b.err != nil {
		return nil, b.err
	}
	return &commonv1.Entry{Object: []byte("{}"), Sigs: [][]byte{[]byte("a"), []byte("b")}}, nil
}

func TestBindRelayPostsTheBindingOrTheOnlyRefusalOfABindJob(t *testing.T) {
	for _, row := range []struct {
		name    string
		err     error
		binding bool
		refusal ownerv1.Refusal
		open    bool
	}{
		{"a binding", nil, true, 0, false},
		{"a refused job", ErrBindRefused, false, ownerv1.Refusal_REFUSAL_INVALID, false},
		{"a job that got no verdict", errors.New("the disk is full"), false, 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			job := &fakeJob{job: &cav1.Job{Key: "sha256:" + strings.Repeat("a", 64), Work: &cav1.Job_Bind{Bind: &cav1.BindJob{Tenant: otherTenant, AdminKeys: []string{keyLine(adminKey)}, Threshold: 1, Nonce: make([]byte, 32)}}}}
			clock := &fakeClock{t: epoch}
			co := newFakeCoordinator(t, clock, job)
			remote, err := DialRemote(co.service, tenant, signerN(relayKey), clock.now)
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewBindRelay(BindConfig{Remote: remote, Binder: stubBinder{row.err}, Now: clock.now, Log: quiet})
			if err != nil {
				t.Fatal(err)
			}
			err = r.stepper(t.Context())
			if res := co.result(0); (res != nil) == row.open || (res.GetBinding() != nil) != row.binding || res.GetRefusal() != row.refusal || errors.Is(err, errOpenJobs) != row.open {
				t.Errorf("step = %v, result %v; want a binding: %v, refusal %v, open: %v", err, res, row.binding, row.refusal, row.open)
			}
		})
	}
}
