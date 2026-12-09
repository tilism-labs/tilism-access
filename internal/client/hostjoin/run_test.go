package hostjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/cpace"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenant         = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	coordinatorPin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	headHash       = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	typedCode      = "4F7K-29QD-M3XP"
	otherCode      = "4F7K-AB12-CD34"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func line(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

type fixture struct {
	head          Head
	web1, web1Rep ssh.PublicKey
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	service, err := svc.New("https://coordinator.example.com", coordinatorPin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	hostEntries, err := policydoc.NewEntries(policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Addrs: policydoc.NewList("192.0.2.10")}})
	if err != nil {
		t.Fatal(err)
	}
	doc := policydoc.Doc{Tenant: tenant, Version: 3, AdminThreshold: 1, Hosts: hostEntries,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: line(newKey(t)), Label: "laptop", Kind: "se"}, policydoc.AdminKey{Key: line(newKey(t)), Label: "phone", Kind: "se"})}
	web1, web1Rep := newKey(t), sshsigtest.P384("web1 report key").PublicKey()
	store := hosts.Hosts{"web1": {Key: line(web1), ReportKey: line(web1Rep), Pin: hosts.PinCode}}
	return fixture{head: Head{Doc: doc, Hash: headHash, Service: service, Hosts: store}, web1: web1, web1Rep: web1Rep}
}

type fakeOwner struct {
	head Head
	err  error
	gate *sync.WaitGroup
}

func (o fakeOwner) Follow(context.Context) (Head, error) {
	if o.gate != nil {
		o.gate.Done()
		o.gate.Wait()
	}
	return o.head, o.err
}

func (fakeOwner) EnrolVersion(context.Context, policydoc.Doc, string) (uint64, error) { return 1, nil }

type server struct {
	sid, ya, offer []byte
	side           *cpace.Initiator
}

func newServer(t *testing.T, typed string, offer hostanchor.Offer) *server {
	t.Helper()
	code, err := agentdoc.ReadJoinCode([]byte(typed))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hostanchor.EncodeOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	sid := make([]byte, 16)
	_, _ = rand.Read(sid)
	side, ya, err := cpace.Start(cpace.Bound{PRS: code.PRS(), SID: sid, AD: raw})
	if err != nil {
		t.Fatal(err)
	}
	return &server{sid: sid, ya: ya, offer: raw, side: side}
}

func offerOf(t *testing.T) hostanchor.Offer {
	t.Helper()
	return hostanchor.Offer{Addrs: []string{"192.0.2.12"}, Arch: "amd64", OS: "linux", Build: "v0.2.0", HostPub: newKey(t), ReportPub: sshsigtest.P384(t.Name()).PublicKey(),
		Hostname: "db2", KRLListing: true, RootLogin: hostanchor.RootDirect}
}

type fakeCoordinator struct {
	mu          sync.Mutex
	srv         *server
	claim       func(*ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error)
	ta          func(honest []byte, answer *ownerv1.AnswerHostJoinRequest) []byte
	waitState   ownerv1.HostJoinState
	claims      int
	answers     []*ownerv1.AnswerHostJoinRequest
	cancels     int
	state       ownerv1.HostJoinState
	honestTa    []byte
	lapsed      bool
	stop        func()
	waits       int
	cancelState ownerv1.HostJoinState
	cancelErr   error
	onCancel    func()
}

type heldWait struct {
	*fakeCoordinator
	hold  <-chan struct{}
	state ownerv1.HostJoinState
}

func (h heldWait) Wait(ctx context.Context, sid []byte, was *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	select {
	case <-h.hold:
	case <-ctx.Done():
	}
	if h.state != 0 {
		return &ownerv1.WaitHostJoinResponse{State: h.state}, nil
	}
	return h.fakeCoordinator.Wait(ctx, sid, was)
}

func (f *fakeCoordinator) Claim(context.Context, string) (*ownerv1.ClaimHostJoinResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	f.lapsed = false
	resp := &ownerv1.ClaimHostJoinResponse{Claim: ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED, Sid: f.srv.sid, Ya: f.srv.ya, Offer: f.srv.offer}
	if f.claim != nil {
		return f.claim(resp)
	}
	return resp, nil
}

func (f *fakeCoordinator) Answer(_ context.Context, req *ownerv1.AnswerHostJoinRequest) (ownerv1.HostJoinState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lapsed {
		return 0, connect.NewError(connect.CodeNotFound, "")
	}
	f.answers = append(f.answers, req)
	if f.state != 0 {
		return f.state, nil
	}
	ta, err := f.srv.side.Finish(req.GetYb(), req.GetAnswer(), req.GetTb())
	f.state, f.honestTa = ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED, ta
	if err != nil {
		f.state = ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED
	}
	return ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, nil
}

func (f *fakeCoordinator) Wait(context.Context, []byte, *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits++
	if f.waitState != 0 {
		if f.waitState == ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED && f.stop != nil {
			f.stop()
		}
		return &ownerv1.WaitHostJoinResponse{State: f.waitState}, nil
	}
	ta := f.honestTa
	if f.ta != nil {
		ta = f.ta(f.honestTa, f.answers[len(f.answers)-1])
	}
	if ta == nil {
		return &ownerv1.WaitHostJoinResponse{State: f.state}, nil
	}
	return &ownerv1.WaitHostJoinResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED, Ta: ta}, nil
}

func (f *fakeCoordinator) Cancel(context.Context, []byte) (ownerv1.HostJoinState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels++
	if f.onCancel != nil {
		f.onCancel()
	}
	if f.cancelErr != nil || f.cancelState != 0 {
		return f.cancelState, f.cancelErr
	}
	return ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED, nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

const testMarkN = 1 << 4

func openTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	store, err := openStore(dir, testMarkN)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func markOf(t *testing.T, store *Store, typed string) (agentdoc.JoinCode, string) {
	t.Helper()
	code, err := agentdoc.ReadJoinCode([]byte(typed))
	if err != nil {
		t.Fatal(err)
	}
	m, err := store.markOf(code)
	if err != nil {
		t.Fatal(err)
	}
	return code, m
}

func runOf(t *testing.T, dir string, fx fixture, coord Coordinator, c *clock) Run {
	t.Helper()
	return Run{Owner: fakeOwner{head: fx.head}, Coordinator: coord, Store: openTestStore(t, dir), Now: c.now}
}

func naming(t *testing.T, fx fixture, server string) fixture {
	t.Helper()
	entries, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Addrs: policydoc.NewList("192.0.2.10")}},
		policydoc.Entry[policydoc.Host]{Name: server, Value: policydoc.Host{Addrs: policydoc.NewList("192.0.2.12")}})
	if err != nil {
		t.Fatal(err)
	}
	fx.head.Doc.Hosts = entries
	return fx
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func TestAnHonestJoinReturnsTheOfferThatTaBound(t *testing.T) {
	fx := newFixture(t)
	offer := offerOf(t)
	coord := &fakeCoordinator{srv: newServer(t, typedCode, offer)}
	got, err := runOf(t, t.TempDir(), fx, coord, newClock()).Answer(t.Context(), []byte(typedCode), "db2", []string{"192.0.2.12"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Offer.HostPub.Marshal(), offer.HostPub.Marshal()) || got.Name != "db2" || got.Anchor.Server != "db2" || got.Anchor.Tenant != tenant || !slices.Equal(got.Addrs, []string{"192.0.2.12"}) {
		t.Errorf("the join returned %+v", got)
	}
}

func TestEachRefusalOfStepsOneToSevenStopsTheRun(t *testing.T) {
	claimOf := func(c ownerv1.HostJoinClaim) func(*ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
		return func(*ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
			return &ownerv1.ClaimHostJoinResponse{Claim: c}, nil
		}
	}
	errFollow := errors.New("the head does not verify")
	for _, c := range []struct {
		name      string
		typed     string
		host      string
		addrs     []string
		followErr error
		setup     func(t *testing.T, fx *fixture, o *hostanchor.Offer, coord *fakeCoordinator, store *Store)
		want      error
	}{
		{name: "step 1: a typo", typed: "4F7K-29QDM3XP", want: agentdoc.ErrTypo},
		{name: "step 1: a code whose secret this device answered", setup: func(t *testing.T, _ *fixture, _ *hostanchor.Offer, _ *fakeCoordinator, s *Store) {
			_, m := markOf(t, s, "ZZZZ-29QD-M3XP")
			if err := s.markAnswered(t.Context(), m, newClock().now()); err != nil {
				t.Fatal(err)
			}
		}, want: ErrTried},
		{name: "step 2: a head that does not verify", followErr: errFollow, want: errFollow},
		{name: "step 3: no server waits", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = func(*ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				return nil, connect.NewError(connect.CodeNotFound, "")
			}
		}, want: ErrNoServer},
		{name: "step 3: in use", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = claimOf(ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_IN_USE)
		}, want: ErrInUse},
		{name: "step 3: used", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = claimOf(ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_USED)
		}, want: ErrUsed},
		{name: "step 3: claimed twice", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = claimOf(ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED_TWICE)
		}, want: ErrClaimedTwice},
		{name: "step 3: too many joins", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = claimOf(ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_TOO_MANY_JOINS)
		}, want: ErrTooManyJoins},
		{name: "step 4: an offer out of form", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				r.Offer = append(r.Offer, ' ')
				return r, nil
			}
		}, want: hostanchor.ErrOffer},
		{name: "step 4: the host key of another server", setup: func(_ *testing.T, fx *fixture, o *hostanchor.Offer, _ *fakeCoordinator, _ *Store) {
			o.HostPub = fx.web1
		}, want: ErrHostKey},
		{name: "step 4: the report key of another server", setup: func(_ *testing.T, fx *fixture, o *hostanchor.Offer, _ *fakeCoordinator, _ *Store) {
			o.ReportPub = fx.web1Rep
		}, want: ErrHostKey},
		{name: "step 4: a host key that the head revokes", setup: func(_ *testing.T, fx *fixture, o *hostanchor.Offer, _ *fakeCoordinator, _ *Store) {
			fx.head.Doc.RevokedHostKeys = policydoc.NewList(line(o.HostPub))
		}, want: ErrHostKey},
		{name: "step 5: a name that is not a server name", host: "DB2", want: bundle.ErrName},
		{name: "step 5: a name that a host holds", host: "web1", want: ErrTaken},
		{name: "step 5: an address that a host holds", addrs: []string{"192.0.2.10"}, want: ErrAddrTaken},
		{name: "step 6: a Ya that is no element", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				r.Ya = bytes.Repeat([]byte{0xff}, 32)
				return r, nil
			}
		}, want: cpace.ErrPoint},
		{name: "step 7: the server refused the answer", setup: func(_ *testing.T, _ *fixture, _ *hostanchor.Offer, c *fakeCoordinator, _ *Store) {
			c.waitState = ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED
		}, want: ErrEnded},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, offer, store := newFixture(t), offerOf(t), openTestStore(t, t.TempDir())
			coord := &fakeCoordinator{}
			if c.setup != nil {
				c.setup(t, &fx, &offer, coord, store)
			}
			coord.srv = newServer(t, typedCode, offer)
			r := Run{Owner: fakeOwner{head: fx.head, err: c.followErr}, Coordinator: coord, Store: store, Now: newClock().now}
			typed, host, addrs := typedCode, "db2", []string{"192.0.2.12"}
			if c.typed != "" {
				typed = c.typed
			}
			if c.host != "" {
				host = c.host
			}
			if c.addrs != nil {
				addrs = c.addrs
			}
			if _, err := r.Answer(t.Context(), []byte(typed), host, addrs); !errors.Is(err, c.want) {
				t.Fatalf("Answer = %v, want %v", err, c.want)
			}
			if strings.HasPrefix(c.name, "step 1") && coord.claims != 0 || !strings.HasPrefix(c.name, "step 7") && len(coord.answers) != 0 {
				t.Errorf("the refused run sent %d claims and %d answers", coord.claims, len(coord.answers))
			}
			if rec, found, _ := store.Read(host); found && rec.Confirmed {
				t.Error("a refused run confirmed its record")
			}
		})
	}
}

func TestAHostileCoordinatorGetsNoJoinConfirmed(t *testing.T) {
	taOfRun := func(t *testing.T, fx fixture, srv *server) []byte {
		t.Helper()
		c := &fakeCoordinator{srv: srv}
		if _, err := runOf(t, t.TempDir(), fx, c, newClock()).Answer(t.Context(), []byte(otherCode), "db3", nil); err != nil {
			t.Fatal(err)
		}
		return c.honestTa
	}
	forged := func([]byte, *ownerv1.AnswerHostJoinRequest) []byte { return bytes.Repeat([]byte{1}, 64) }
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, fx fixture, offer hostanchor.Offer, coord *fakeCoordinator)
	}{
		{"a swapped Ya, from a guess at the secret", func(t *testing.T, _ fixture, _ hostanchor.Offer, coord *fakeCoordinator) {
			guess := newServer(t, "4F7K-0000-0000", offerOf(t))
			coord.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				r.Ya = guess.ya
				return r, nil
			}
			coord.ta = forged
		}},
		{"the device's own Tb reflected as Ta", func(_ *testing.T, _ fixture, _ hostanchor.Offer, coord *fakeCoordinator) {
			coord.ta = func(_ []byte, a *ownerv1.AnswerHostJoinRequest) []byte { return a.GetTb() }
		}},
		{"a changed offer", func(t *testing.T, _ fixture, _ hostanchor.Offer, coord *fakeCoordinator) {
			changed, err := hostanchor.EncodeOffer(offerOf(t))
			if err != nil {
				t.Fatal(err)
			}
			coord.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				r.Offer = changed
				return r, nil
			}
			coord.ta = forged
		}},
		{"a replayed Ta, of this server's earlier code", func(t *testing.T, fx fixture, offer hostanchor.Offer, coord *fakeCoordinator) {
			replayed := taOfRun(t, fx, newServer(t, otherCode, offer))
			coord.ta = func([]byte, *ownerv1.AnswerHostJoinRequest) []byte { return replayed }
		}},
		{"a Ta of another server's run", func(t *testing.T, fx fixture, _ hostanchor.Offer, coord *fakeCoordinator) {
			other := taOfRun(t, fx, newServer(t, otherCode, offerOf(t)))
			coord.ta = func([]byte, *ownerv1.AnswerHostJoinRequest) []byte { return other }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, dir, offer := newFixture(t), t.TempDir(), offerOf(t)
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offer)}
			c.setup(t, fx, offer, coord)
			r := runOf(t, dir, fx, coord, newClock())
			if _, err := r.Answer(t.Context(), []byte(typedCode), "db2", nil); !errors.Is(err, cpace.ErrConfirm) {
				t.Fatalf("Answer = %v, want %v", err, cpace.ErrConfirm)
			}
			rec, _, err := r.Store.Read("db2")
			if err != nil {
				t.Fatal(err)
			}
			if rec.Confirmed || rec.End != EndMismatch || rec.TaSHA256 != nil || coord.cancels != 1 {
				t.Errorf("the record is confirmed %t, ends %q, keeps ta_sha256 %t, and the run sent %d cancels", rec.Confirmed, rec.End, rec.TaSHA256 != nil, coord.cancels)
			}
		})
	}
}

func TestASecretIsAnsweredOnce(t *testing.T) {
	fx, dir := newFixture(t), t.TempDir()
	coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
	var gate sync.WaitGroup
	gate.Add(2)
	errs := make([]error, 2)
	var done sync.WaitGroup
	for i, name := range []string{"db2", "db3"} {
		r := runOf(t, dir, fx, coord, newClock())
		r.Owner = fakeOwner{head: fx.head, gate: &gate}
		done.Go(func() { _, errs[i] = r.Answer(context.Background(), []byte(typedCode), name, nil) })
	}
	done.Wait()
	if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs...), ErrTried) {
		t.Fatalf("the overlapping runs ended %v and %v, want 1 join and 1 ErrTried", errs[0], errs[1])
	}
	if _, err := runOf(t, dir, fx, coord, newClock()).Answer(t.Context(), []byte(typedCode), "db4", nil); !errors.Is(err, ErrTried) {
		t.Errorf("a run after a restart = %v, want %v", err, ErrTried)
	}
	if len(coord.answers) != 1 {
		t.Errorf("the service got %d answers, want 1", len(coord.answers))
	}
}

func TestNothingIsConfirmedBeforeTa(t *testing.T) {
	for _, tc := range []struct {
		name string
		ta   func(honest []byte, _ *ownerv1.AnswerHostJoinRequest) []byte
		want error
		end  End
	}{
		{"the server's Ta", nil, nil, ""},
		{"the server's Ta with 1 bit flipped", func(honest []byte, _ *ownerv1.AnswerHostJoinRequest) []byte {
			return append([]byte{honest[0] ^ 1}, honest[1:]...)
		}, cpace.ErrConfirm, EndMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, dir, c := newFixture(t), t.TempDir(), newClock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t)), waitState: ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, stop: cancel}
			if _, err := runOf(t, dir, fx, coord, c).Answer(ctx, []byte(typedCode), "db2", nil); !errors.Is(err, ErrWaiting) {
				t.Fatalf("Answer = %v, want %v", err, ErrWaiting)
			}
			r := runOf(t, dir, fx, coord, c)
			if rec, _, err := r.Store.Read("db2"); err != nil || rec.Confirmed || !rec.Answered || rec.End != "" {
				t.Fatalf("the waiting record is confirmed %t, answered %t, ends %q (%v)", rec.Confirmed, rec.Answered, rec.End, err)
			}
			coord.waitState, coord.ta = 0, tc.ta
			if _, err := r.Resume(t.Context(), "db2"); !errors.Is(err, tc.want) {
				t.Fatalf("Resume = %v, want %v", err, tc.want)
			}
			if rec, _, _ := r.Store.Read("db2"); rec.Confirmed != (tc.want == nil) || rec.End != tc.end || rec.TaSHA256 != nil {
				t.Errorf("the record after Ta is confirmed %t, ends %q and keeps ta_sha256 %t", rec.Confirmed, rec.End, rec.TaSHA256 != nil)
			}
		})
	}
}

func TestARecordHoldsNoTa(t *testing.T) {
	fx, dir := newFixture(t), t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t)), waitState: ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, stop: cancel}
	if _, err := runOf(t, dir, fx, coord, newClock()).Answer(ctx, []byte(typedCode), "db2", nil); !errors.Is(err, ErrWaiting) {
		t.Fatalf("Answer = %v, want %v", err, ErrWaiting)
	}
	raw, err := os.ReadFile(filepath.Join(dir, localstate.HostJoinsDir, "record-db2.json")) //nolint:gosec // G304: a file of the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	if len(coord.honestTa) != 64 {
		t.Fatalf("the server's Ta is %d bytes", len(coord.honestTa))
	}
	for _, held := range [][]byte{coord.honestTa, []byte(base64.StdEncoding.EncodeToString(coord.honestTa)), []byte(hex.EncodeToString(coord.honestTa)), []byte("mac_key")} {
		if bytes.Contains(raw, held) {
			t.Errorf("the record holds %.12s…", held)
		}
	}
}

func TestACancelLeavesAFinalRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  Record
	}{
		{"a record that holds an end", Record{Name: "db2", Handle: "4F7K", SID: make([]byte, 16), AnsweredAt: 1, End: EndWrongCode}},
		{"a record past the approval", Record{Name: "db2", Handle: "4F7K", SID: make([]byte, 16), AnsweredAt: 1, Confirmed: true, Approved: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coord := &fakeCoordinator{}
			r := runOf(t, t.TempDir(), newFixture(t), coord, newClock())
			if err := r.Store.Write(tc.rec); err != nil {
				t.Fatal(err)
			}
			kept, final, err := r.Cancel(t.Context(), "db2")
			if err != nil || !final || kept.End != tc.rec.End {
				t.Fatalf("Cancel = %q, %t, %v, want the record's own end and true", kept.End, final, err)
			}
			if rec, _, _ := r.Store.Read("db2"); coord.cancels != 0 || rec.End != tc.rec.End || rec.Approved != tc.rec.Approved {
				t.Errorf("the service got %d cancels, and the record ends %q, approved %t", coord.cancels, rec.End, rec.Approved)
			}
		})
	}
}

func TestANewCodeReplacesARecordOnlyBeforeTheApproval(t *testing.T) {
	for _, tc := range []struct {
		name        string
		approved    bool
		end         End
		headNames   bool
		want        error
		wantOld     bool
		wantCancels int
	}{
		{name: "a record that waits for Ta", wantCancels: 1},
		{name: "a record past the approval whose server the head names", approved: true, headNames: true, wantOld: true},
		{name: "a record past the approval that holds an end", approved: true, end: "joined", headNames: true, want: ErrTaken},
		{name: "a record past the approval whose server the head no longer names", approved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, dir, c := newFixture(t), t.TempDir(), newClock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
			if !tc.approved {
				first.waitState, first.stop = ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, cancel
			}
			r := runOf(t, dir, fx, first, c)
			old, err := r.Answer(ctx, []byte(typedCode), "db2", nil)
			if tc.approved {
				rec, _, rerr := r.Store.Read("db2")
				rec.Approved, rec.End = true, tc.end
				err = errors.Join(err, rerr, r.Store.Write(rec))
			} else if errors.Is(err, ErrWaiting) {
				err = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.headNames {
				fx = naming(t, fx, "db2")
			}
			secondOffer := offerOf(t)
			second := &fakeCoordinator{srv: newServer(t, otherCode, secondOffer)}
			var endAtClaim End
			cancelsAtClaim := -1
			second.claim = func(resp *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				rec, _, _ := r.Store.Read("db2")
				endAtClaim, cancelsAtClaim = rec.End, second.cancels
				return resp, nil
			}
			got, err := runOf(t, dir, fx, second, c).Answer(t.Context(), []byte(otherCode), "db2", nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Answer = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			want, claims := secondOffer, 1
			if tc.wantOld {
				want, claims = old.Offer, 0
			}
			if second.claims != claims || second.cancels != tc.wantCancels || !bytes.Equal(got.Offer.HostPub.Marshal(), want.HostPub.Marshal()) {
				t.Errorf("the service got %d claims and %d cancels, want %d and %d, and the join is the one wanted %t",
					second.claims, second.cancels, claims, tc.wantCancels, bytes.Equal(got.Offer.HostPub.Marshal(), want.HostPub.Marshal()))
			}
			if !tc.wantOld && (cancelsAtClaim != tc.wantCancels || !tc.approved && endAtClaim != EndCancelled) {
				t.Errorf("at the second claim the service had %d cancels and the old record ended %q", cancelsAtClaim, endAtClaim)
			}
		})
	}
}

func TestAnEndRecordsWhatTheServiceSays(t *testing.T) {
	waiting := Record{Name: "db2", Handle: "4F7K", SID: make([]byte, 16), AnsweredAt: 1, Answered: true}
	approved := Record{Name: "db2", Handle: "4F7K", SID: make([]byte, 16), AnsweredAt: 1, Answered: true, Confirmed: true, Approved: true}
	for _, tc := range []struct {
		name        string
		rec         Record
		cancelState ownerv1.HostJoinState
		cancelErr   error
		endJoin     End
		endSID      []byte
		want        error
		wantEnd     End
		wantCancels int
	}{
		{name: "a cancel of a join that the service holds no longer", rec: waiting, cancelErr: connect.NewError(connect.CodeNotFound, ""), wantEnd: EndCancelled, wantCancels: 1},
		{name: "a cancel of a join that the server refused", rec: waiting, cancelState: ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED, wantEnd: EndWrongCode, wantCancels: 1},
		{name: "a cancel of a join that expired", rec: waiting, cancelState: ownerv1.HostJoinState_HOST_JOIN_STATE_EXPIRED, wantEnd: EndExpired, wantCancels: 1},
		{name: "an end after the approval", rec: approved, endJoin: "apply-refused", wantEnd: "apply-refused"},
		{name: "an end of an earlier join of the name", rec: approved, endJoin: "joined", endSID: bytes.Repeat([]byte{7}, 16), want: ErrEnded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coord := &fakeCoordinator{cancelState: tc.cancelState, cancelErr: tc.cancelErr}
			r := runOf(t, t.TempDir(), newFixture(t), coord, newClock())
			if err := r.Store.Write(tc.rec); err != nil {
				t.Fatal(err)
			}
			var err error
			if tc.endJoin != "" {
				joined := Joined{Name: "db2", SID: tc.rec.SID}
				if tc.endSID != nil {
					joined.SID = tc.endSID
				}
				err = r.EndJoin(t.Context(), joined, Ending{End: tc.endJoin})
			} else {
				_, _, err = r.Cancel(t.Context(), "db2")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("the end = %v, want %v", err, tc.want)
			}
			if rec, _, _ := r.Store.Read("db2"); rec.End != tc.wantEnd || coord.cancels != tc.wantCancels {
				t.Errorf("the record ends %q and the service got %d cancels, want %q and %d", rec.End, coord.cancels, tc.wantEnd, tc.wantCancels)
			}
		})
	}
}

func TestARecordThatLapsesBeforeTheApprovalEndsWithTheService(t *testing.T) {
	for _, tc := range []struct {
		name     string
		confirm  bool
		approved bool
		want     error
	}{
		{name: "a confirmed record", confirm: true, want: ErrEnded},
		{name: "a record that waits for Ta", want: ErrEnded},
		{name: "a record past the approval", confirm: true, approved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, dir, c := newFixture(t), t.TempDir(), newClock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
			if !tc.confirm {
				coord.waitState, coord.stop = ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, cancel
			}
			r := runOf(t, dir, fx, coord, c)
			if _, err := r.Answer(ctx, []byte(typedCode), "db2", nil); err != nil && !errors.Is(err, ErrWaiting) {
				t.Fatal(err)
			}
			if tc.approved {
				rec, _, err := r.Store.Read("db2")
				rec.Approved = true
				if err = errors.Join(err, r.Store.Write(rec)); err != nil {
					t.Fatal(err)
				}
			}
			c.t = c.t.Add(answeredLife)
			if _, err := r.Resume(t.Context(), "db2"); !errors.Is(err, tc.want) {
				t.Fatalf("Resume = %v, want %v", err, tc.want)
			}
			wantEnd, wantCancels := EndExpired, 1
			if tc.want == nil {
				wantEnd, wantCancels = "", 0
			}
			if rec, _, _ := r.Store.Read("db2"); rec.End != wantEnd || coord.cancels != wantCancels {
				t.Errorf("the record ends %q and the service got %d cancels, want %q and %d", rec.End, coord.cancels, wantEnd, wantCancels)
			}
		})
	}
}

func TestASecondApprovalOfAJoinWaitsForTheFirstAndPublishesNothing(t *testing.T) {
	r := runOf(t, t.TempDir(), newFixture(t), &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}, newClock())
	joined, err := r.Answer(t.Context(), []byte(typedCode), "db2", nil)
	if err != nil {
		t.Fatal(err)
	}
	secondDone := make(chan error, 1)
	var secondErr error
	secondEarly, secondPublished := false, false
	firstErr := r.Approve(t.Context(), joined, func(context.Context) (Approval, error) {
		go func() {
			secondDone <- r.Approve(t.Context(), joined, func(context.Context) (Approval, error) {
				secondPublished = true
				return Approval{Published: true}, nil
			})
		}()
		select {
		case secondErr = <-secondDone:
			secondEarly = true
		case <-time.After(200 * time.Millisecond):
		}
		return Approval{Published: true}, nil
	})
	if !secondEarly {
		secondErr = <-secondDone
	}
	if rec, _, _ := r.Store.Read("db2"); firstErr != nil || secondEarly || !errors.Is(secondErr, ErrApproved) || secondPublished || !rec.Approved {
		t.Errorf("the approvals ended %v and %v, the second was done before db2 was let go %t and published %t, and db2 is approved %t, want nil, %v, false, false and true",
			firstErr, secondErr, secondEarly, secondPublished, rec.Approved, ErrApproved)
	}
}

func TestAWaitThatTheServiceAnswersAtOncePauses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t)), waitState: ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED}
	if _, err := runOf(t, t.TempDir(), newFixture(t), coord, newClock()).Answer(ctx, []byte(typedCode), "db2", nil); !errors.Is(err, ErrWaiting) {
		t.Fatalf("Answer = %v, want %v", err, ErrWaiting)
	}
	if coord.waits != 1 {
		t.Errorf("the run made %d waits, want 1", coord.waits)
	}
}

type writer struct {
	fx        fixture
	c         *clock
	store     *Store
	coord     *fakeCoordinator
	other     *server
	letPollGo func()
}

func (w writer) run(coord Coordinator) Run {
	return Run{Owner: fakeOwner{head: w.fx.head}, Coordinator: coord, Store: w.store, Now: w.c.now}
}

func TestTwoRunsOfOneNameTakeTurns(t *testing.T) {
	for _, tc := range []struct {
		name         string
		second       func(ctx context.Context, w writer) ([]byte, error)
		pollState    ownerv1.HostJoinState
		wantFirst    error
		wantApproved bool
	}{
		{name: "a second code", pollState: ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED, wantFirst: ErrEnded,
			second: func(ctx context.Context, w writer) ([]byte, error) {
				coord := &fakeCoordinator{srv: w.other, onCancel: w.letPollGo}
				_, err := w.run(coord).Answer(ctx, []byte(otherCode), "db2", nil)
				if coord.cancels != 1 {
					err = errors.Join(err, fmt.Errorf("the second run sent %d cancels, want 1", coord.cancels))
				}
				return w.other.sid, err
			}},
		{name: "a run with no code that confirms the join, and the CLI's approval", wantApproved: true,
			second: func(ctx context.Context, w writer) ([]byte, error) {
				_, err := w.run(w.coord).Resume(ctx, "db2")
				rec, _, rerr := w.store.Read("db2")
				rec.Approved = true
				err = errors.Join(err, rerr, w.store.Write(rec))
				w.letPollGo()
				return w.coord.srv.sid, err
			}},
		{name: "the CLI's write of another record of db2", wantFirst: ErrEnded, wantApproved: true,
			second: func(_ context.Context, w writer) ([]byte, error) {
				sid := bytes.Repeat([]byte{7}, 16)
				err := w.store.Write(Record{Name: "db2", Handle: "4F7K", SID: sid, AnsweredAt: 1, Answered: true, Confirmed: true, Approved: true})
				w.letPollGo()
				return sid, err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, c := newFixture(t), newClock()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			inClaim, release, hold := make(chan struct{}), make(chan struct{}), make(chan struct{})
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
			coord.claim = func(resp *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
				close(inClaim)
				<-release
				return resp, nil
			}
			w := writer{fx: fx, c: c, store: openTestStore(t, t.TempDir()), coord: coord, other: newServer(t, otherCode, offerOf(t)),
				letPollGo: sync.OnceFunc(func() { close(hold) })}
			first := w.run(heldWait{fakeCoordinator: coord, hold: hold, state: tc.pollState})
			firstDone, secondDone := make(chan error, 1), make(chan error, 1)
			var sid []byte
			go func() { _, err := first.Answer(ctx, []byte(typedCode), "db2", nil); firstDone <- err }()
			<-inClaim
			go func() {
				var err error
				sid, err = tc.second(ctx, w)
				secondDone <- err
			}()
			var secondErr error
			secondEarly := false
			select {
			case secondErr = <-secondDone:
				secondEarly = true
			case <-time.After(200 * time.Millisecond):
			}
			close(release)
			firstErr := <-firstDone
			if !secondEarly {
				secondErr = <-secondDone
			}
			if secondEarly || !errors.Is(firstErr, tc.wantFirst) || secondErr != nil {
				t.Fatalf("the writer was done before db2 was let go %t, and the runs ended %v and %v, want %v and nil", secondEarly, firstErr, secondErr, tc.wantFirst)
			}
			if rec, _, _ := w.store.Read("db2"); !rec.Confirmed || rec.Approved != tc.wantApproved || !bytes.Equal(rec.SID, sid) {
				t.Errorf("db2's record is confirmed %t and approved %t, want approved %t, and it is the wanted join's %t", rec.Confirmed, rec.Approved, tc.wantApproved, bytes.Equal(rec.SID, sid))
			}
		})
	}
}

// TestAMarkIsAScryptOfTheSecretUnderTheDevicesSalt holds the mark to scrypt with N 2^15, r 8 and p 1, so that a reader of
// the owner state cannot try the 2^40 secrets in a code's 900 seconds.
func TestAMarkIsAScryptOfTheSecretUnderTheDevicesSalt(t *testing.T) {
	owner := t.TempDir()
	store, err := OpenStore(owner)
	if err != nil {
		t.Fatal(err)
	}
	code, m := markOf(t, store, typedCode)
	var s salt
	if _, err := readPrivate(filepath.Join(owner, localstate.HostJoinsDir, saltFile), maxMarkFile, &s); err != nil {
		t.Fatal(err)
	}
	want, err := scrypt.Key([]byte(code.Secret()), s.Salt, 1<<15, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	if m != hex.EncodeToString(want) || len(s.Salt) != 16 {
		t.Errorf("the mark is %s, want scrypt of the secret under the salt of %d bytes", m, len(s.Salt))
	}
}

func TestNoFileNameOrErrorHoldsAMark(t *testing.T) {
	owner := t.TempDir()
	store := openTestStore(t, owner)
	code, m := markOf(t, store, typedCode)
	if err := store.markAnswered(t.Context(), m, newClock().now()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(owner, localstate.HostJoinsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	held := func(s string) bool { return strings.Contains(s, m) || strings.Contains(s, code.Secret()) }
	for _, e := range entries {
		if held(e.Name()) {
			t.Errorf("the store holds a file named %s", e.Name())
		}
		if strings.HasPrefix(e.Name(), markPrefix) {
			if err := os.Chmod(filepath.Join(dir, e.Name()), 0o644); err != nil { //nolint:gosec // G302: a mark that the test makes unreadable to the store
				t.Fatal(err)
			}
		}
	}
	err = store.markAnswered(t.Context(), m, newClock().now())
	if err == nil || held(err.Error()) {
		t.Errorf("markAnswered over a mark that does not read = %v, want an error that holds no mark", err)
	}
}

func TestASecondPeekKeepsTheFirstClaimsTime(t *testing.T) {
	c := newClock()
	start := c.t
	r := runOf(t, t.TempDir(), newFixture(t), &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}, c)
	for range 2 {
		if _, err := r.Peek(t.Context(), []byte(typedCode)); err != nil {
			t.Fatal(err)
		}
		c.t = c.t.Add(100 * time.Second)
	}
	_, m := markOf(t, r.Store, typedCode)
	if kept, _, err := r.Store.readClaim("4F7K", m); err != nil || kept.ClaimedAt != start.Unix() {
		t.Errorf("the kept claim was claimed at %d (%v), want %d", kept.ClaimedAt, err, start.Unix())
	}
}

func TestAClaimThatLapsedIsClaimedAgain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		swapYa      bool
		want        error
		wantAnswers int
	}{
		{"the same message 1", false, nil, 1},
		{"another message 1", true, ErrTried, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, dir, c := newFixture(t), t.TempDir(), newClock()
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
			r := runOf(t, dir, fx, coord, c)
			code, mark := markOf(t, r.Store, typedCode)
			m1, err := r.claim(t.Context(), code.Handle)
			if err != nil {
				t.Fatal(err)
			}
			answer, anchor, err := r.answerFor(t.Context(), fx.head, "db2", nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := Record{Name: "db2", Handle: code.Handle, Mark: mark, SID: m1.GetSid(), Ya: m1.GetYa(), Offer: m1.GetOffer(), Anchor: anchor, ClaimedAt: c.t.Unix()}
			if _, err := r.respond(t.Context(), code, rec, answer); err != nil {
				t.Fatal(err)
			}
			if tc.swapYa {
				other := newServer(t, typedCode, offerOf(t))
				coord.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
					r.Ya = other.ya
					return r, nil
				}
			}
			c.t = c.t.Add(claimLapse)
			coord.lapsed = true
			if _, err := r.Answer(t.Context(), []byte(typedCode), "db2", nil); !errors.Is(err, tc.want) {
				t.Fatalf("Answer = %v, want %v", err, tc.want)
			}
			if coord.claims != 2 || len(coord.answers) != tc.wantAnswers {
				t.Errorf("the service got %d claims and %d answers, want 2 and %d", coord.claims, len(coord.answers), tc.wantAnswers)
			}
		})
	}
}

func TestAnAnswerTakesThePeeksClaim(t *testing.T) {
	for _, tc := range []struct {
		name        string
		after       time.Duration
		changeOffer bool
		want        error
		wantClaims  int
		wantAnswers int
	}{
		{"a kept claim under its 300 seconds", claimLapse - time.Second, false, nil, 1, 1},
		{"a lapsed kept claim and a claim again of the same offer", claimLapse, false, nil, 2, 1},
		{"a lapsed kept claim and a claim again of another offer", claimLapse, true, ErrOfferChanged, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, dir, c := newFixture(t), t.TempDir(), newClock()
			coord := &fakeCoordinator{srv: newServer(t, typedCode, offerOf(t))}
			r := runOf(t, dir, fx, coord, c)
			if _, err := r.Peek(t.Context(), []byte(typedCode)); err != nil {
				t.Fatal(err)
			}
			if tc.changeOffer {
				changed, err := hostanchor.EncodeOffer(offerOf(t))
				if err != nil {
					t.Fatal(err)
				}
				coord.claim = func(r *ownerv1.ClaimHostJoinResponse) (*ownerv1.ClaimHostJoinResponse, error) {
					r.Offer = changed
					return r, nil
				}
			}
			c.t = c.t.Add(tc.after)
			if _, err := r.Answer(t.Context(), []byte(typedCode), "db2", []string{"192.0.2.12"}); !errors.Is(err, tc.want) {
				t.Fatalf("Answer = %v, want %v", err, tc.want)
			}
			if coord.claims != tc.wantClaims || len(coord.answers) != tc.wantAnswers {
				t.Errorf("the service got %d claims and %d answers, want %d and %d", coord.claims, len(coord.answers), tc.wantClaims, tc.wantAnswers)
			}
			code, mark := markOf(t, r.Store, typedCode)
			if tc.want == nil {
				if _, kept, err := r.Store.readClaim(code.Handle, mark); err != nil || kept {
					t.Errorf("the answered run left its kept claim %t (%v)", kept, err)
				}
				return
			}
			answered, err := r.Store.answered(mark)
			rec, _, rerr := r.Store.Read("db2")
			if err != nil || rerr != nil || answered || rec.End != EndMismatch || rec.Answer != nil || coord.cancels != 1 {
				t.Errorf("the refused run marked the secret %t, ended %q, made an answer %t and sent %d cancels (%v, %v)", answered, rec.End, rec.Answer != nil, coord.cancels, err, rerr)
			}
		})
	}
}

func TestRecordsAndMarksLapse(t *testing.T) {
	start := newClock().now()
	for _, c := range []struct {
		name     string
		rec      Record
		after    time.Duration
		wantLaps bool
	}{
		{"an unanswered record before 900 seconds", Record{ClaimedAt: start.Unix()}, claimLife - time.Second, false},
		{"an unanswered record at 900 seconds", Record{ClaimedAt: start.Unix()}, claimLife, true},
		{"an answered record at 900 seconds", Record{ClaimedAt: start.Unix(), AnsweredAt: start.Unix()}, claimLife, false},
		{"an answered record at 930 seconds", Record{ClaimedAt: start.Unix(), AnsweredAt: start.Unix()}, answeredLife, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.rec.lapsed(start.Add(c.after)); got != c.wantLaps {
				t.Errorf("lapsed = %t, want %t", got, c.wantLaps)
			}
		})
	}
	t.Run("a mark lives 930 seconds", func(t *testing.T) {
		store := openTestStore(t, t.TempDir())
		_, code := markOf(t, store, typedCode)
		_, other := markOf(t, store, otherCode)
		if err := store.markAnswered(t.Context(), code, start); err != nil {
			t.Fatal(err)
		}
		if err := store.markAnswered(t.Context(), other, start.Add(answeredLife-time.Second)); err != nil {
			t.Fatal(err)
		}
		if answered, err := store.answered(code); err != nil || !answered {
			t.Fatalf("the mark before 930 seconds reads %t, %v", answered, err)
		}
		if err := store.markAnswered(t.Context(), other, start.Add(answeredLife)); !errors.Is(err, ErrTried) {
			t.Fatalf("a second mark of 1 secret = %v, want %v", err, ErrTried)
		}
		if answered, err := store.answered(code); err != nil || answered {
			t.Errorf("the mark at 930 seconds reads %t, %v, want gone", answered, err)
		}
	})
	t.Run("a kept claim lives to its code's 900 seconds", func(t *testing.T) {
		store := openTestStore(t, t.TempDir())
		code, mark := markOf(t, store, typedCode)
		if err := store.keepClaim(keptClaim{Handle: code.Handle, Mark: mark, ClaimedAt: start.Unix()}); err != nil {
			t.Fatal(err)
		}
		for i, at := range []time.Duration{claimLife - time.Second, claimLife} {
			_, other := markOf(t, store, []string{otherCode, "4F7K-0000-0000"}[i])
			if err := store.markAnswered(t.Context(), other, start.Add(at)); err != nil {
				t.Fatal(err)
			}
			if _, kept, err := store.readClaim(code.Handle, mark); err != nil || kept != (at < claimLife) {
				t.Errorf("the claim after %v is kept %t (%v)", at, kept, err)
			}
		}
	})
}
