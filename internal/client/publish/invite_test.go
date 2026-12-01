package publish

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	inviteAgent = "web-agent"
	codePrompt  = "Type the pairing code"
)

// stepClock is the clock of an invite test, which the service's handlers move 1 second a call, so a wait of 15 minutes
// ends in milliseconds.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type typed struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *typed) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.Read(p)
}

func (t *typed) type_(s string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.WriteString(s)
}

func (t *typed) unread() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.Len()
}

type cancelled struct {
	id     string
	reason ownerv1.CancelReason
}

// inviteFake is the coordination service's invite procedures. Every field that a test sets is set before the run starts, and
// a hook runs with the lock held.
type inviteFake struct {
	clock *stepClock

	mu      sync.Mutex
	stored  map[string]*ownerv1.StoredInvite
	extra   []*ownerv1.InviteRow
	created bool
	probe   func(proc string) // runs at the start of each call that follows the first answered CreateInvite, with no lock held
	calls   []string
	bodies  [][]byte // each request as its protobuf encoding, so that a secret in any field is a byte string in it
	creates []*ownerv1.CreateInviteRequest
	cancels []cancelled
	reveals []*ownerv1.RevealInviteRequest
	lists   int
	waits   int

	createFails  int
	createAnswer func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error)
	listAnswer   func(n int, rows []*ownerv1.InviteRow) *ownerv1.ListInvitesResponse
	waitAnswer   func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error)
	waitCuts     int
	waitHold     time.Duration
	getAnswer    func(stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error)
	cancelAnswer func(req *ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error)
	revealAnswer func(req *ownerv1.RevealInviteRequest) *ownerv1.RevealInviteResponse
	onReveal     func(req *ownerv1.RevealInviteRequest)
}

func (f *inviteFake) enter(proc string, msg proto.Message) {
	body, err := proto.Marshal(msg)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	f.calls = append(f.calls, proc)
	f.bodies = append(f.bodies, body)
	probe := f.probe
	if !f.created {
		probe = nil
	}
	f.mu.Unlock()
	if probe != nil {
		probe(proc)
	}
}

func (f *inviteFake) create(req *ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
	f.enter("CreateInvite", req)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates = append(f.creates, proto.Clone(req).(*ownerv1.CreateInviteRequest)) //nolint:forcetypeassert // Clone returns the type it is given
	if f.createAnswer != nil {
		return f.createAnswer(req)
	}
	id, err := inviteIDOf(req.GetInvite().GetPayload())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	verdict := ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
	if _, held := f.stored[id]; held {
		verdict = ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
	} else {
		f.stored[id] = &ownerv1.StoredInvite{Invite: proto.Clone(req.GetInvite()).(*commonv1.Signed), State: ownerv1.InviteState_INVITE_STATE_OPEN, Seal: bytes.Clone(req.GetSeal())} //nolint:forcetypeassert // see above
	}
	if len(f.creates) <= f.createFails {
		return nil, connect.NewError(connect.CodeUnavailable, "the answer was lost")
	}
	f.created = true
	held, ok := f.stored[id]
	if !ok {
		return nil, connect.NewError(connect.CodeInternal, "the fake holds no invite "+id+" after storing it")
	}
	return &ownerv1.CreateInviteResponse{Verdict: verdict, InviteId: &id, State: &held.State}, nil
}

func inviteIDOf(payload []byte) (string, error) {
	if inv, err := agentdoc.DecodeInvite(payload); err == nil {
		return inv.InviteID, nil
	}
	dev, err := agentdoc.DecodeDeviceInvite(payload)
	return dev.InviteID, err
}

func listingRow(payload []byte) (name string, expires uint64, err error) {
	if inv, err := agentdoc.DecodeInvite(payload); err == nil {
		return inv.Agent, inv.Expires, nil
	}
	dev, err := agentdoc.DecodeDeviceInvite(payload)
	return dev.Label, dev.Expires, err
}

func (f *inviteFake) rows() []*ownerv1.InviteRow {
	rows := append([]*ownerv1.InviteRow(nil), f.extra...)
	for id, s := range f.stored {
		name, expires, err := listingRow(s.GetInvite().GetPayload())
		if err != nil {
			panic(err)
		}
		rows = append(rows, &ownerv1.InviteRow{InviteId: id, Agent: name, State: s.GetState(), Expires: expires})
	}
	slices.SortStableFunc(rows, func(a, b *ownerv1.InviteRow) int { return cmp.Compare(b.GetExpires(), a.GetExpires()) })
	return rows
}

func (f *inviteFake) list(_ *ownerv1.ListInvitesRequest) (*ownerv1.ListInvitesResponse, error) {
	f.enter("ListInvites", &ownerv1.ListInvitesRequest{})
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if f.listAnswer != nil {
		return f.listAnswer(f.lists, f.rows()), nil
	}
	return &ownerv1.ListInvitesResponse{Invites: f.rows()}, nil
}

func (f *inviteFake) get(id string) (*ownerv1.StoredInvite, error) {
	s, ok := f.stored[id]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no such invite")
	}
	return proto.Clone(s).(*ownerv1.StoredInvite), nil //nolint:forcetypeassert // Clone returns the type it is given
}

func (f *inviteFake) getInvite(req *ownerv1.OwnerServiceGetInviteRequest) (*ownerv1.OwnerServiceGetInviteResponse, error) {
	f.enter("GetInvite", req)
	f.mu.Lock()
	defer f.mu.Unlock()
	s, err := f.get(req.GetInviteId())
	if err == nil && f.getAnswer != nil {
		s, err = f.getAnswer(s)
	}
	if err != nil {
		return nil, err
	}
	return &ownerv1.OwnerServiceGetInviteResponse{Invite: s}, nil
}

// wait answers at once and moves the clock by its hold (waitHold). A call that waitCuts takes waits for its context's end without the
// lock, so that the run's other calls are not held behind it.
func (f *inviteFake) wait(ctx context.Context, req *ownerv1.WaitInviteRequest) (*ownerv1.WaitInviteResponse, error) {
	f.enter("WaitInvite", req)
	f.mu.Lock()
	cut := f.waitCuts > 0
	if cut {
		f.waitCuts--
	}
	f.mu.Unlock()
	if cut {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	hold := cmp.Or(f.waitHold, time.Second)
	// A call whose caller has already given up is not counted, but its hold still passed. A clock that stood still would
	// cut every retry at the same real time, and on a loaded machine the wait would never reach its bound.
	if err := ctx.Err(); err != nil {
		f.clock.advance(hold)
		return nil, err
	}
	f.waits++
	f.clock.advance(hold)
	s, err := f.get(req.GetInviteId())
	if err == nil && f.waitAnswer != nil {
		s, err = f.waitAnswer(f.waits, s)
	}
	if err != nil {
		return nil, err
	}
	return &ownerv1.WaitInviteResponse{Invite: s}, nil
}

func (f *inviteFake) cancel(req *ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
	f.enter("CancelInvite", req)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, cancelled{req.GetInviteId(), req.GetReason()})
	if f.cancelAnswer != nil {
		return f.cancelAnswer(req)
	}
	if s, ok := f.stored[req.GetInviteId()]; ok {
		s.State = ownerv1.InviteState_INVITE_STATE_CANCELLED
		return &ownerv1.CancelInviteResponse{State: s.State}, nil
	}
	for _, row := range f.extra {
		if row.GetInviteId() == req.GetInviteId() {
			row.State = ownerv1.InviteState_INVITE_STATE_CANCELLED
			return &ownerv1.CancelInviteResponse{State: row.State}, nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, "no such invite")
}

func (f *inviteFake) reveal(req *ownerv1.RevealInviteRequest) (*ownerv1.RevealInviteResponse, error) {
	f.enter("RevealInvite", req)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reveals = append(f.reveals, proto.Clone(req).(*ownerv1.RevealInviteRequest)) //nolint:forcetypeassert // Clone returns the type it is given
	if f.revealAnswer != nil {
		return f.revealAnswer(req), nil
	}
	s, ok := f.stored[req.GetInviteId()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no such invite")
	}
	if s.GetState() != ownerv1.InviteState_INVITE_STATE_JOINED {
		stale := ownerv1.Refusal_REFUSAL_STALE
		return &ownerv1.RevealInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &stale}, nil
	}
	for _, held := range s.GetReveals() {
		if held.GetDevice() == req.GetDevice() {
			return &ownerv1.RevealInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}, nil
		}
	}
	s.Reveals = append(s.Reveals, &ownerv1.InviteReveal{Device: req.GetDevice(), Reveal: bytes.Clone(req.GetReveal())})
	if f.onReveal != nil {
		f.onReveal(req)
	}
	return &ownerv1.RevealInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
}

func (f *inviteFake) edit(t *testing.T, id string, change func(*ownerv1.StoredInvite)) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.stored[id]
	if !ok {
		t.Fatalf("the service holds no invite %s", id)
	}
	change(s)
}

func (f *inviteFake) joinWith(t *testing.T, id string, entry *commonv1.Entry) {
	t.Helper()
	f.edit(t, id, func(s *ownerv1.StoredInvite) { s.Join, s.State = entry, ownerv1.InviteState_INVITE_STATE_JOINED })
}

func (f *inviteFake) setState(t *testing.T, id string, state ownerv1.InviteState) {
	t.Helper()
	f.edit(t, id, func(s *ownerv1.StoredInvite) { s.State = state })
}

func (f *inviteFake) reopen(t *testing.T, id string) {
	t.Helper()
	f.edit(t, id, func(s *ownerv1.StoredInvite) {
		s.State, s.Join, s.JoinedFrom = ownerv1.InviteState_INVITE_STATE_OPEN, nil, nil
	})
}

func (f *inviteFake) hold(id, name string, state ownerv1.InviteState, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extra = append(f.extra, &ownerv1.InviteRow{InviteId: id, Agent: name, State: state, Expires: uint64(now.Add(time.Hour).Unix())}) //nolint:gosec // G115: the test clock is after 1970
}

func (f *inviteFake) snapshot() (calls []string, creates []*ownerv1.CreateInviteRequest, cancels []cancelled) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]*ownerv1.CreateInviteRequest(nil), f.creates...), append([]cancelled(nil), f.cancels...)
}

func (f *coordinatorFake) CreateInvite(ctx context.Context, req *ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.CreateInvite(ctx, req)
	}
	return f.invites.create(req)
}

func (f *coordinatorFake) ListInvites(ctx context.Context, req *ownerv1.ListInvitesRequest) (*ownerv1.ListInvitesResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.ListInvites(ctx, req)
	}
	return f.invites.list(req)
}

func (f *coordinatorFake) GetInvite(ctx context.Context, req *ownerv1.OwnerServiceGetInviteRequest) (*ownerv1.OwnerServiceGetInviteResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.GetInvite(ctx, req)
	}
	return f.invites.getInvite(req)
}

func (f *coordinatorFake) WaitInvite(ctx context.Context, req *ownerv1.WaitInviteRequest) (*ownerv1.WaitInviteResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.WaitInvite(ctx, req)
	}
	return f.invites.wait(ctx, req)
}

func (f *coordinatorFake) RevealInvite(ctx context.Context, req *ownerv1.RevealInviteRequest) (*ownerv1.RevealInviteResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.RevealInvite(ctx, req)
	}
	return f.invites.reveal(req)
}

func (f *coordinatorFake) CancelInvite(ctx context.Context, req *ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
	if f.invites == nil {
		return f.UnimplementedOwnerServiceHandler.CancelInvite(ctx, req)
	}
	return f.invites.cancel(req)
}

type inviteWorld struct {
	*world
	clock *stepClock
	inv   *inviteFake
	in    *typed
	agent ssh.Signer
	name  string
	code  string
}

const ownSeal = "own"

func sealedWorld(t *testing.T) *world {
	t.Helper()
	w := helperWorld(t, sealKeyNamed(t, ownSeal))
	key, err := sealKeyFor(ownSeal).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	w.helper.set(t, signertest.SealKeyEnv, signertest.SealKeySetting(key))
	return w
}

func cliSealedWorld(t *testing.T) *world {
	t.Helper()
	w := publishedWorld(t)
	signWithKeyFile(t, w)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("the seal-only publish: %v\n%s", err, w.out)
	}
	if w.state(t).SealKey == "" {
		t.Fatal("the seal-only publish gave this device no seal key")
	}
	return w
}

func newInviteWorld(t *testing.T) *inviteWorld { return inviteWorldOn(t, cliSealedWorld(t)) }

func inviteWorldOn(t *testing.T, w *world) *inviteWorld {
	t.Helper()
	clock := &stepClock{t: time.Now()}
	w.admin.Now, w.co.now = clock.Now, clock.Now
	inv := &inviteFake{clock: clock, stored: map[string]*ownerv1.StoredInvite{}}
	w.co.invites = inv
	agent, _ := ed25519Signer(t)
	in := &typed{}
	w.admin.In = in
	return &inviteWorld{world: w, clock: clock, inv: inv, in: in, agent: agent, name: inviteAgent}
}

func (w *inviteWorld) invite(t *testing.T, answers string) (*InviteRun, error) {
	t.Helper()
	w.in.type_(answers)
	return w.publisher().InviteAgent(t.Context(), w.name)
}

func (w *inviteWorld) started(t *testing.T) *InviteRun {
	t.Helper()
	run, err := w.invite(t, "")
	if err != nil {
		t.Fatalf("InviteAgent: %v\n%s", err, w.out)
	}
	return run
}

func (w *inviteWorld) agentJoins(t *testing.T, run *InviteRun) *commonv1.Entry {
	t.Helper()
	text, err := run.Token().Encode()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := join.DecodeToken(text)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := w.joinFor(tok)
	if err != nil {
		t.Fatal(err)
	}
	w.inv.joinWith(t, run.id, entry)
	return entry
}

// joinFor makes no call to the service, so a hook of the service can use it where t.Fatal may not be called.
func (w *inviteWorld) joinFor(tok join.Token) (*commonv1.Entry, error) {
	doc, err := tok.NewJoin(w.agent.PublicKey(), w.clock.Now())
	if err != nil {
		return nil, err
	}
	sigs, err := tok.SignJoin(doc, w.agent)
	if err != nil {
		return nil, err
	}
	return &commonv1.Entry{Object: doc, Sigs: sigs}, nil
}

// typesAtTheReveal has the owner type answer(code) for each code that the agent shows from a stored reveal, and answer runs
// with the service's lock held.
func (w *inviteWorld) typesAtTheReveal(answer func(shown string) string) {
	w.inv.onReveal = func(req *ownerv1.RevealInviteRequest) {
		code, err := agentdoc.InviteCode(tenant, req.GetInviteId(), req.GetDevice(), w.agent.PublicKey(), req.GetReveal())
		if err != nil {
			panic(err)
		}
		w.code = code
		w.in.type_(answer(code[:4] + "-" + code[4:]))
	}
}

func (w *inviteWorld) signatures(t *testing.T) int { return len(w.asked(t)) }

func TestAgentInviteRefusesBeforeItSigns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T) *inviteWorld
		answer  string
		is      error
		want    string
	}{
		{name: "a name that is no agent's", is: nil, want: "is not an agent name", prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.name = "owner-login"
			return w
		}},
		{name: "no terminal", is: ErrNeedsTerminal, prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.admin.Terminal = false
			return w
		}},
		{name: "no published policy", want: "no published policy", prepare: func(t *testing.T) *inviteWorld {
			return inviteWorldOn(t, newWorld(t, "", nil))
		}},
		// The open invite and the yes show that the gate runs before the open invites are settled: a gate below them would cancel it.
		{name: "a device whose read key has no seal key in the head", is: keys.ErrNoSealKey, answer: "y\n", want: "tilism publish", prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, publishedWorld(t))
			w.inv.hold(strings.Repeat("ab", 16), inviteAgent, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
			return w
		}},
		{name: "a signer helper that answers another seal key than the head's", is: keys.ErrSealKeyChanged, prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, sealedWorld(t))
			w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, "moved"))
			return w
		}},
		{name: "a signer helper that answers unknown command", is: keys.ErrSealKeyChanged, want: "unknown command", prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, sealedWorld(t))
			w.helper.set(t, signertest.SealPubEnv, "")
			return w
		}},
		{name: "a head that has lapsed", is: policydoc.ErrExpired, prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.later(400 * 24 * time.Hour)
			return w
		}},
		{name: "a read key that can't be opened", want: "passphrase", prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			s := w.state(t)
			s.ReadKeyStore = "passphrase"
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			session, err := os.MkdirTemp("", "k") //nolint:usetesting // t.TempDir() can pass the limit of a unix socket's path
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(session) })
			base := w.admin.Getenv
			w.admin.Getenv = func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return session
				}
				return base(k)
			}
			w.admin.Passphrase = func(string) ([]byte, error) { return nil, errors.New("no passphrase here") }
			return w
		}},
		{name: "an open invite for the name that the owner keeps", is: ErrOpenInvite, answer: "n\n", want: "tilism agent add", prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.inv.hold(strings.Repeat("ab", 16), inviteAgent, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
			return w
		}},
		{name: "a policy.yaml that has the agent already", is: policy.ErrAgentExists, want: "tilism agent revoke " + inviteAgent, prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.writePolicy(t, "hosts: {}\nagents:\n  "+inviteAgent+": {key: "+keyLineOf(t)+"}\n")
			return w
		}},
		{name: "a policy.yaml that can't be read", want: "nothing was signed", prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.writePolicy(t, "hosts: [\n")
			return w
		}},
		{name: "a policy.yaml that parses and has a finding, which AddAgent would refuse after the touch", want: "nothing was signed", prepare: func(t *testing.T) *inviteWorld {
			w := newInviteWorld(t)
			w.writePolicy(t, "hosts: {}\nagents: {}\n")
			return w
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.prepare(t)
			signed, requests := w.signatures(t), len(w.co.requests)
			w.in.type_(tc.answer)
			run, err := w.publisher().InviteAgent(t.Context(), w.name)
			if run != nil || err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("InviteAgent = %v, %v, want no run and an error that is %v and says %q", run, err, tc.is, tc.want)
			}
			_, creates, cancels := w.inv.snapshot()
			if got := w.signatures(t) - signed; got != 0 || len(creates) != 0 || len(cancels) != 0 || len(w.co.requests) != requests {
				t.Errorf("the run recorded %d signatures, sent %d CreateInvite calls, %d cancels and %d other requests, want none of them", got, len(creates), len(cancels), len(w.co.requests)-requests)
			}
		})
	}
}

func (w *inviteWorld) matched(t *testing.T) (*InviteRun, join.Matched) {
	t.Helper()
	run := w.started(t)
	w.agentJoins(t, run)
	w.typesAtTheReveal(func(shown string) string { return strings.ToLower(shown) + "\n" })
	m, err := run.AwaitJoin(t.Context())
	if err != nil {
		t.Fatalf("AwaitJoin: %v\n%s", err, w.out)
	}
	return run, m
}

func TestAgentInviteRunsFromTheSignedInviteToTheMatchedKey(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run, m := w.matched(t)
	_, creates, _ := w.inv.snapshot()
	if len(creates) != 1 {
		t.Fatalf("the service took %d CreateInvite calls, want 1", len(creates))
	}
	inv := creates[0].GetInvite()
	if _, err := agentdoc.VerifyInvite(t.Context(), w.verifier, policydoc.NamespaceKeys(w.headDoc(t)), tenant, inv.GetPayload(), inv.GetSig()); err != nil {
		t.Errorf("the invite that the service holds does not verify under the head's admin keys: %v", err)
	}
	if m.Agent() != inviteAgent || m.Key() == nil || !bytes.Equal(m.Key().Marshal(), w.agent.PublicKey().Marshal()) || m.InviteID() != run.id {
		t.Errorf("Matched is %q with key %v for invite %s, want the agent %q with the key of its join for invite %s", m.Agent(), m.Key(), m.InviteID(), inviteAgent, run.id)
	}
	w.inv.setState(t, run.id, ownerv1.InviteState_INVITE_STATE_APPROVED)
	if err := run.AfterPublish(t.Context()); err != nil {
		t.Errorf("AfterPublish = %v, want nil for an approved invite", err)
	}
	if err := run.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
	if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 {
		t.Errorf("the run sent %d cancels after the publish, want none", len(cancels))
	}
}

func (w *inviteWorld) sentInvite(t *testing.T) *ownerv1.CreateInviteRequest {
	t.Helper()
	_, creates, _ := w.inv.snapshot()
	if len(creates) != 1 {
		t.Fatalf("the service took %d CreateInvite calls, want 1", len(creates))
	}
	return creates[0]
}

func TestTheInviteCommitsToEachSealedNonce(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	w.phonePublishes(t, func(d *policydoc.Doc) {
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), otherDevice(t, *d))...)
	})
	run := w.started(t)
	defer func() { _ = run.Close() }()
	sent, head := w.sentInvite(t), w.headDoc(t)
	verified, err := agentdoc.VerifyInvite(t.Context(), w.verifier, policydoc.NamespaceKeys(head), tenant, sent.GetInvite().GetPayload(), sent.GetInvite().GetSig())
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := verified.Invite()
	seal, err := agentdoc.DecodeSeal(sent.GetSeal())
	if err != nil {
		t.Fatal(err)
	}
	if version, _ := run.Token().Anchor(); seal.Version != version || version != head.Version {
		t.Errorf("the seal is of version %d and the token anchors version %d, want both the head's %d", seal.Version, version, head.Version)
	}
	own, err := w.state(t).InviteDevice(head)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Commits.Len() != 2 || seal.Recipients.Len() != 2 {
		t.Fatalf("the invite has %d commits and the seal %d recipients, want 1 of each for each of the head's 2 seal keys", inv.Commits.Len(), seal.Recipients.Len())
	}
	for i, entry := range seal.Recipients.All() {
		if got := inv.Commits.At(i).Device; got != entry.Device {
			t.Errorf("commit %d is for %q and seal entry %d for %q, want the seal's order", i, got, i, entry.Device)
		}
		var nonce []byte
		if entry.Device == own {
			nonce, err = w.admin.OpenOwnSeal(t.Context(), w.paths.Owner, w.state(t), verified, head, sent.GetSeal())
		} else {
			var key *ecdh.PrivateKey
			if key, err = signertest.Key("seal key " + entry.Device).ECDH(); err != nil {
				t.Fatal(err)
			}
			nonce, err = agentdoc.OpenInvite(verified, head, entry.Device, key, sent.GetSeal())
		}
		if err != nil {
			t.Errorf("the entry of %s does not open under its seal key: %v", entry.Device, err)
			continue
		}
		if err := verified.CheckReveal(entry.Device, nonce); err != nil {
			t.Errorf("the nonce of %s misses its commit: %v", entry.Device, err)
		}
	}
}

func TestTheTokenHashesTheInviteThatWasSent(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run := w.started(t)
	defer func() { _ = run.Close() }()
	text, err := run.Token().Encode()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := join.DecodeToken(text)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := tok.InviteHash(), sha256.Sum256(w.sentInvite(t).GetInvite().GetPayload()); got != want {
		t.Errorf("the token's INVITE_HASH is %x, want %x, the SHA-256 of the invite that the service took", got, want)
	}
}

func TestAgentInviteCancelsAnOpenInviteForTheSameNameOnAYes(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	old, other := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	w.inv.hold(old, inviteAgent, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
	w.inv.hold(other, "db-agent", ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
	run, err := w.invite(t, "y\n")
	if err != nil {
		t.Fatalf("InviteAgent: %v\n%s", err, w.out)
	}
	defer func() { _ = run.Close() }()
	_, creates, cancels := w.inv.snapshot()
	if len(cancels) != 1 || cancels[0] != (cancelled{old, ownerv1.CancelReason_CANCEL_REASON_OWNER}) || len(creates) != 1 {
		t.Errorf("the service took cancels %v and %d creates, want 1 cancel of %s with the reason OWNER and 1 create", cancels, len(creates), old)
	}
	if told := w.out.String(); strings.Count(told, "An invite for ") != 1 || !strings.Contains(told, "An invite for "+inviteAgent+" is open until") {
		t.Errorf("the owner was asked:\n%s\nwant the 1 question about the invite for %s", told, inviteAgent)
	}
}

func TestTheInviteSecretLeavesThisDeviceOnlyInTheToken(t *testing.T) {
	// The walk below covers the temporary directory, which on a CI runner is shared with every other job, so it is this test's own.
	// Serial, because t.Setenv sets it for the whole process.
	t.Setenv("TMPDIR", t.TempDir())
	w := newInviteWorld(t)
	run, _ := w.matched(t)
	text, err := run.Token().Encode()
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(w.out, text)
	w.inv.setState(t, run.id, ownerv1.InviteState_INVITE_STATE_APPROVED)
	if err := run.AfterPublish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := run.Close(); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(strings.Fields(text)[6])
	if err != nil || len(seed) != 32 {
		t.Fatalf("the token's 7th word is not a 32-byte seed in hex: %v", err)
	}
	forms := map[string][]byte{
		"raw": seed, "hex": []byte(hex.EncodeToString(seed)), "base64": []byte(base64.StdEncoding.EncodeToString(seed)),
		"base64url": []byte(base64.URLEncoding.EncodeToString(seed)), "base64raw": []byte(base64.RawStdEncoding.EncodeToString(seed)),
		"base64rawurl": []byte(base64.RawURLEncoding.EncodeToString(seed)),
	}
	w.inv.mu.Lock()
	for i, body := range w.inv.bodies {
		for form, secret := range forms {
			if bytes.Contains(body, secret) {
				t.Errorf("the request %s that the service took holds the seed as %s", w.inv.calls[i], form)
			}
		}
	}
	w.inv.mu.Unlock()
	for _, dir := range []string{w.paths.Owner, os.TempDir()} {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil //nolint:nilerr // a file that can't be read can't hold anything that this test could name
			}
			if info, err := d.Info(); err != nil || info.Size() > 4<<20 {
				return nil //nolint:nilerr // see above
			}
			raw, err := os.ReadFile(path) //nolint:gosec // G304: the path is under the test's own directories
			if err != nil {
				return nil //nolint:nilerr // see above
			}
			for form, secret := range forms {
				if bytes.Contains(raw, secret) {
					t.Errorf("%s holds the seed as %s", path, form)
				}
			}
			return nil
		})
	}
	told := w.out.String()
	for form, secret := range forms {
		want := 0
		if form == "hex" {
			want = 1
		}
		if got := strings.Count(told, string(secret)); got != want {
			t.Errorf("the output holds the seed as %s %d times, want %d", form, got, want)
		}
	}
}

func TestAgentInviteWaitsForTheJoinWithoutTheOwnerLock(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	var mu sync.Mutex
	var tries int
	var busy []string
	w.inv.probe = func(proc string) {
		err := w.admin.LockedState(func(localstate.Paths, *keys.State) error { return nil })
		mu.Lock()
		defer mu.Unlock()
		tries++
		if err != nil {
			busy = append(busy, fmt.Sprintf("%s met %v", proc, err))
		}
	}
	run, _ := w.matched(t)
	w.inv.setState(t, run.id, ownerv1.InviteState_INVITE_STATE_APPROVED)
	if err := run.AfterPublish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mu.Lock(); tries < 3 || len(busy) != 0 {
		t.Errorf("the service was asked %d times after the create, and the owner lock was held when it was asked: %q", tries, busy)
	}
	mu.Unlock()
}

func TestTheCodePromptCountsNoLineThatIsNotACode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, typo string }{
		{"an empty line", ""},
		{"a line over the 64 bytes that the prompt keeps, which ends in the code", strings.Repeat("A", 70) + "ZZZZ-ZZZZ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			w.agentJoins(t, run)
			w.typesAtTheReveal(func(shown string) string { return tc.typo + "\n" + shown + "\n" })
			m, err := run.AwaitJoin(t.Context())
			if err != nil || m.Key() == nil {
				t.Fatalf("AwaitJoin = %v, %v, want the match after the typo", m.Key(), err)
			}
			if got := strings.Count(w.out.String(), codePrompt); got != 2 {
				t.Errorf("the owner was asked %d times, want 2", got)
			}
			pins, err := join.OpenPins(w.paths.Owner, w.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			if n, err := pins.Misses(run.id); err != nil || n != 0 {
				t.Errorf("the store counts %d codes that differed (%v), want none", n, err)
			}
		})
	}
}

func TestTheLastWrongCodeSaysWhatIsTrueWhenItsCancelFails(t *testing.T) {
	t.Parallel()
	mismatch, owner := ownerv1.CancelReason_CANCEL_REASON_MISMATCH, ownerv1.CancelReason_CANCEL_REASON_OWNER
	tests := []struct {
		name    string
		cancel  func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error)
		want    []string
		reasons []ownerv1.CancelReason
	}{
		{name: "a cancel that fails", want: []string{"This device approves it no more", "tries the cancel again when this command ends", "ends at"}, reasons: []ownerv1.CancelReason{mismatch, owner},
			cancel: func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
			}},
		{name: "a cancel that finds the key in the policy", want: []string{"tilism agent revoke " + inviteAgent}, reasons: []ownerv1.CancelReason{mismatch},
			cancel: func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
				return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_APPROVED}, nil
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			w.agentJoins(t, run)
			w.inv.cancelAnswer = tc.cancel
			w.typesAtTheReveal(func(string) string { return strings.Repeat("ZZZZ-ZZZZ\n", join.MaxMisses) })
			m, err := run.AwaitJoin(t.Context())
			if m.Key() != nil || !errors.Is(err, join.ErrMismatch) {
				t.Fatalf("AwaitJoin = %v, %v, want no key and %v", m.Key(), err, join.ErrMismatch)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error is %q, want it to say %q", err, want)
				}
			}
			_ = run.Close()
			var want []cancelled
			for _, reason := range tc.reasons {
				want = append(want, cancelled{run.id, reason})
			}
			if _, _, cancels := w.inv.snapshot(); !slices.Equal(cancels, want) {
				t.Errorf("the service took cancels %v, want %v", cancels, want)
			}
		})
	}
}

func TestTheApproverRevealsOnlyAfterItVerifiedAndPinnedTheJoin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		forged   bool
		revealed bool
	}{
		{name: "a join that verifies", revealed: true},
		{name: "a join that the invite key did not sign", forged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			entry := w.agentJoins(t, run)
			if tc.forged {
				sig, err := sshsig.Sign(w.phone, agentdoc.NamespaceJoin, entry.GetObject())
				if err != nil {
					t.Fatal(err)
				}
				w.inv.edit(t, run.id, func(s *ownerv1.StoredInvite) { s.Join.Sigs[0] = sig })
			}
			pin := filepath.Join(w.paths.Owner, localstate.InvitePinsDir, run.id)
			var pinnedAtReveal error
			w.typesAtTheReveal(func(shown string) string {
				_, pinnedAtReveal = os.Lstat(pin)
				return shown + "\n"
			})
			_, err := run.AwaitJoin(t.Context())
			calls, _, _ := w.inv.snapshot()
			revealAt, waitAt := slices.Index(calls, "RevealInvite"), slices.Index(calls, "WaitInvite")
			if (revealAt >= 0) != tc.revealed || (err == nil) != tc.revealed {
				t.Fatalf("the calls were %v and AwaitJoin gave %v, want a reveal = %v", calls, err, tc.revealed)
			}
			if tc.revealed && (waitAt < 0 || waitAt > revealAt || pinnedAtReveal != nil) {
				t.Errorf("the calls were %v and the pin at the reveal was %v, want the join's WaitInvite before the reveal and the pin on disk", calls, pinnedAtReveal)
			}
			if _, statErr := os.Lstat(pin); !tc.revealed && !errors.Is(statErr, fs.ErrNotExist) {
				t.Errorf("a join that did not verify was pinned (%v)", statErr)
			}
		})
	}
}

func TestAnApproverAtThreeMissesCancelsWithoutAsking(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run := w.started(t)
	entry := w.agentJoins(t, run)
	pins, err := join.OpenPins(w.paths.Owner, w.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.Pin(run.id, entry.GetObject(), run.pending.Expires()); err != nil {
		t.Fatal(err)
	}
	for range join.MaxMisses {
		if _, err := pins.Miss(run.id); err != nil {
			t.Fatal(err)
		}
	}
	w.in.type_("ZZZZ-ZZZZ\n")
	repaired := "that is not the pairing code. An earlier run on this device counted 3 codes that differed and asks for no more, so the invite for " + inviteAgent + " is cancelled."
	if _, err := run.AwaitJoin(t.Context()); !errors.Is(err, join.ErrMismatch) || !strings.HasPrefix(err.Error(), repaired) {
		t.Fatalf("AwaitJoin = %v, want %v that starts %q", err, join.ErrMismatch, repaired)
	}
	calls, _, cancels := w.inv.snapshot()
	if len(cancels) != 1 || cancels[0].reason != ownerv1.CancelReason_CANCEL_REASON_MISMATCH || slices.Contains(calls, "RevealInvite") {
		t.Errorf("the service took cancels %v and the calls %v, want 1 cancel with the reason MISMATCH and no reveal", cancels, calls)
	}
	if strings.Contains(w.out.String(), codePrompt) || w.in.unread() == 0 {
		t.Errorf("the owner was asked for a code:\n%s", w.out)
	}
}

func (w *inviteWorld) otherInvite(t *testing.T, run *InviteRun) *ownerv1.StoredInvite {
	t.Helper()
	other, err := join.NewInvite(bytes.NewReader(bytes.Repeat([]byte{0x77}, 48)), w.clock.Now(), tenant, w.name, run.head)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := other.Token(run.token.Account())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.phone, agentdoc.NamespaceInvite, other.Document())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := tok.NewJoin(w.agent.PublicKey(), w.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := tok.SignJoin(doc, w.agent)
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.StoredInvite{
		Invite: &commonv1.Signed{Payload: other.Document(), Sig: sig}, State: ownerv1.InviteState_INVITE_STATE_JOINED,
		Join: &commonv1.Entry{Object: doc, Sigs: sigs},
	}
}

func TestAgentInviteAsksForNoCodeUnlessTheJoinIsThisRunsAlone(t *testing.T) {
	t.Parallel()
	second := func(rows func(own []*ownerv1.InviteRow) []*ownerv1.InviteRow, next string) func(int, []*ownerv1.InviteRow) *ownerv1.ListInvitesResponse {
		return func(n int, own []*ownerv1.InviteRow) *ownerv1.ListInvitesResponse {
			resp := &ownerv1.ListInvitesResponse{Invites: own}
			if n == 2 {
				resp.Invites = rows(own)
				if next != "" {
					resp.Next = &next
				}
			}
			return resp
		}
	}
	extraRow := func(own []*ownerv1.InviteRow) []*ownerv1.InviteRow {
		return append(own, &ownerv1.InviteRow{InviteId: strings.Repeat("ee", 16), Agent: inviteAgent, State: ownerv1.InviteState_INVITE_STATE_OPEN, Expires: own[0].GetExpires()})
	}
	tests := []struct {
		name  string
		setup func(t *testing.T, w *inviteWorld, run *InviteRun)
		is    error
		want  string
	}{
		{name: "another invite for the name that an admin key signed, served for this one", is: join.ErrNotThisInvite, setup: func(t *testing.T, w *inviteWorld, run *InviteRun) {
			stored := w.otherInvite(t, run)
			w.inv.waitAnswer = func(int, *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) { return stored, nil }
		}},
		{name: "2 open invites for the name", is: ErrOtherOpenInvite, want: "Run tilism agent add again, answer y", setup: func(_ *testing.T, w *inviteWorld, _ *InviteRun) {
			w.inv.listAnswer = second(extraRow, "")
		}},
		{name: "no open invite for the name", is: ErrOtherOpenInvite, want: "Run tilism agent add again, answer y", setup: func(_ *testing.T, w *inviteWorld, _ *InviteRun) {
			w.inv.listAnswer = second(func([]*ownerv1.InviteRow) []*ownerv1.InviteRow { return nil }, "")
		}},
		{name: "a listing that has a next page", setup: func(_ *testing.T, w *inviteWorld, _ *InviteRun) {
			w.inv.listAnswer = second(func(own []*ownerv1.InviteRow) []*ownerv1.InviteRow { return own }, "page-2")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			w.agentJoins(t, run)
			tc.setup(t, w, run)
			w.in.type_("ABCDEFGH\n")
			m, err := run.AwaitJoin(t.Context())
			if m.Key() != nil || err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("AwaitJoin = %v, %v, want no key and an error that is %v and says %q", m.Key(), err, tc.is, tc.want)
			}
			if strings.Contains(w.out.String(), codePrompt) {
				t.Errorf("the owner was asked for the code:\n%s", w.out)
			}
			if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 {
				t.Errorf("a refusal that asked nothing cancelled %v, which is Close's to do", cancels)
			}
			if w.in.unread() == 0 {
				t.Error("what the owner typed was read, so the run read an answer that it had no question for")
			}
		})
	}
}

func TestTheWaitForAJoinEndsAtTheInvitesExpiry(t *testing.T) {
	t.Parallel()
	const hold = 10 * time.Second
	const most = int((join.InviteLife + waitGrace) / hold)
	w := newInviteWorld(t)
	w.inv.waitHold = hold
	w.inv.waitAnswer = func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		if n > most {
			t.Errorf("the run asked for the join a %dth time, past the %d that the invite's life and the grace allow", n, most)
			return nil, connect.NewError(connect.CodeAborted, "stop")
		}
		return stored, nil
	}
	run := w.started(t)
	bound := run.expires.Add(waitGrace)
	_, err := run.AwaitJoin(t.Context())
	if !errors.Is(err, join.ErrExpired) {
		t.Errorf("AwaitJoin = %v, want %v", err, join.ErrExpired)
	}
	if end := w.clock.Now(); end.Before(bound) || !end.Before(bound.Add(hold)) {
		t.Errorf("the wait ended with the clock at %v, want it at the bound %v or less than %v past it", end, bound, hold)
	}
	w.inv.mu.Lock()
	defer w.inv.mu.Unlock()
	if w.inv.waits != most && w.inv.waits != most-1 {
		t.Errorf("the service was asked %d times, want %d, or %d when the last call was cut", w.inv.waits, most, most-1)
	}
}

func TestTheWaitEndsOnTheStatesThatEndAnInvite(t *testing.T) {
	t.Parallel()
	state := func(s ownerv1.InviteState) func(int, *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		return func(_ int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
			stored.State = s
			return stored, nil
		}
	}
	tests := []struct {
		name  string
		serve func(int, *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error)
		is    error
		want  string
	}{
		{name: "cancelled, by a second use of the token or by the owner", serve: state(ownerv1.InviteState_INVITE_STATE_CANCELLED),
			want: "Either its token was used twice, or you cancelled it, for example by running tilism agent add " + inviteAgent + " in another terminal"},
		{name: "expired", serve: state(ownerv1.InviteState_INVITE_STATE_EXPIRED), is: join.ErrExpired},
		{name: "approved before this device approved it", serve: state(ownerv1.InviteState_INVITE_STATE_APPROVED), want: "Another of your devices may have"},
		{name: "a service that is down", want: "could not be asked", serve: func(int, *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
			return nil, connect.NewError(connect.CodeUnavailable, "down")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			w.agentJoins(t, run)
			w.inv.waitAnswer = tc.serve
			_, err := run.AwaitJoin(t.Context())
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.want) || strings.Contains(w.out.String(), codePrompt) {
				t.Errorf("AwaitJoin = %v, want an error that is %v and says %q, and no question", err, tc.is, tc.want)
			}
		})
	}
}

func TestCreateInviteResendsTheSameBytesAfterALostAnswer(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	w.inv.createFails = 1
	run := w.started(t)
	defer func() { _ = run.Close() }()
	_, creates, _ := w.inv.snapshot()
	if len(creates) != 2 {
		t.Fatalf("the service took %d creates, want 2", len(creates))
	}
	if !proto.Equal(creates[0], creates[1]) || len(creates[0].GetSeal()) == 0 {
		t.Errorf("the resend is equal to the first request = %v, with a seal of %d bytes; want the same request, seal included", proto.Equal(creates[0], creates[1]), len(creates[0].GetSeal()))
	}
}

func TestALostCreateIsCancelledAfterTheRunsContextEnded(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		stop()
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	run, err := w.publisher().InviteAgent(ctx, w.name)
	if run != nil || err == nil || !strings.Contains(err.Error(), "it ends at") {
		t.Fatalf("InviteAgent = %v, %v, want no run and an error that says when the invite ends", run, err)
	}
	_, creates, cancels := w.inv.snapshot()
	if len(creates) != 1 || len(cancels) != 1 || cancels[0].reason != ownerv1.CancelReason_CANCEL_REASON_OWNER {
		t.Fatalf("the service took %d creates and cancels %v, want 1 create and 1 cancel with the reason OWNER", len(creates), cancels)
	}
	if sent, err := agentdoc.DecodeInvite(creates[0].GetInvite().GetPayload()); err != nil || cancels[0].id != sent.InviteID {
		t.Errorf("the cancel is of %q, want the invite that the create sent", cancels[0].id)
	}
}

func TestCreateInviteRefusalsSayWhatToDo(t *testing.T) {
	t.Parallel()
	answer := func(v ownerv1.UploadVerdict, why *ownerv1.Refusal, idOf func(string) string) func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		return func(req *ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
			inv, err := agentdoc.DecodeInvite(req.GetInvite().GetPayload())
			if err != nil {
				return nil, err
			}
			resp := &ownerv1.CreateInviteResponse{Verdict: v, Refusal: why}
			if why == nil {
				id, open := idOf(inv.InviteID), ownerv1.InviteState_INVITE_STATE_OPEN
				resp.InviteId, resp.State = &id, &open
			}
			return resp, nil
		}
	}
	same := func(id string) string { return id }
	refused := func(r ownerv1.Refusal) *ownerv1.Refusal { return &r }
	tests := []struct {
		name   string
		answer func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error)
		want   string
	}{
		{name: "stored", answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil, same)},
		{name: "duplicate", answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, nil, same)},
		{name: "a clock outside the window", want: "Check this device's clock",
			answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refused(ownerv1.Refusal_REFUSAL_WINDOW), same)},
		{name: "16 invites held", want: "holds 16 invites",
			answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refused(ownerv1.Refusal_REFUSAL_CAP), same)},
		{name: "a key that the head does not hold", want: "not an admin key",
			answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refused(ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY), same)},
		{name: "any other refusal, named", want: "REFUSAL_INVALID",
			answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refused(ownerv1.Refusal_REFUSAL_INVALID), same)},
		{name: "a service that never answers, which may hold the invite", want: "it ends at",
			answer: func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
			}},
		{name: "an invite stored under another ID", want: "another ID",
			answer: answer(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil, func(string) string { return strings.Repeat("ab", 16) })},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			w.inv.createAnswer = tc.answer
			run, err := w.invite(t, "")
			if tc.want == "" {
				if err != nil || run == nil {
					t.Fatalf("InviteAgent = %v, %v, want a run", run, err)
				}
				_ = run.Close()
				return
			}
			if run != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("InviteAgent = %v, %v, want no run and an error that says %q", run, err, tc.want)
			}
		})
	}
}

func TestAKeyFromACancelledInviteSaysToRevokeIt(t *testing.T) {
	t.Parallel()
	serve := func(s ownerv1.InviteState) func(*ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		return func(stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
			stored.State = s
			return stored, nil
		}
	}
	isLook := func(err error) bool {
		_, ok := errors.AsType[*LookError](err)
		return ok
	}
	tests := []struct {
		name  string
		serve func(*ownerv1.StoredInvite) (*ownerv1.StoredInvite, error)
		check func(error) bool
		want  string
	}{
		{name: "approved", serve: serve(ownerv1.InviteState_INVITE_STATE_APPROVED), check: func(err error) bool { return err == nil }},
		{name: "cancelled", serve: serve(ownerv1.InviteState_INVITE_STATE_CANCELLED), want: "tilism agent revoke " + inviteAgent,
			check: func(err error) bool { return errors.Is(err, ErrApprovedCancelled) }},
		{name: "still joined", serve: serve(ownerv1.InviteState_INVITE_STATE_JOINED), want: "does not show its invite approved",
			check: isLook},
		{name: "a service that can't be asked", want: "could not read the invite", check: isLook,
			serve: func(*ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			run := w.started(t)
			w.agentJoins(t, run)
			w.inv.getAnswer = tc.serve
			err := run.AfterPublish(t.Context())
			if !tc.check(err) || (tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want))) {
				t.Errorf("AfterPublish = %v, want an error that says %q", err, tc.want)
			}
			if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 || run.Close() != nil {
				t.Errorf("a published invite was cancelled: %v", cancels)
			}
		})
	}
}

func TestCloseCancelsOnlyOnTheEndsAfterWhichNoDeviceMayApprove(t *testing.T) {
	t.Parallel()
	declined := func(t *testing.T, w *inviteWorld) *InviteRun {
		run := w.started(t)
		w.agentJoins(t, run)
		w.typesAtTheReveal(func(shown string) string { return strings.ToLower(shown) + "\nn\n" })
		m, err := run.AwaitJoin(t.Context())
		if err != nil {
			t.Fatalf("AwaitJoin: %v\n%s", err, w.out)
		}
		if err := run.PublishAgent(t.Context(), m); !errors.Is(err, errNotConfirmed) {
			t.Fatalf("PublishAgent = %v, want %v", err, errNotConfirmed)
		}
		return run
	}
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *inviteWorld) *InviteRun
		close   int
		cancels int
		wantErr string
	}{
		{name: "a join that the invite key did not sign", close: 1, cancels: 1, prepare: func(t *testing.T, w *inviteWorld) *InviteRun {
			run := w.started(t)
			w.agentJoins(t, run)
			w.inv.edit(t, run.id, func(s *ownerv1.StoredInvite) { s.Join.Sigs[0] = s.Join.Sigs[1] })
			if _, err := run.AwaitJoin(t.Context()); !errors.Is(err, join.ErrBadJoin) {
				t.Fatalf("AwaitJoin = %v, want %v", err, join.ErrBadJoin)
			}
			return run
		}},
		{name: "a join that matched and whose publish the owner declined", close: 1, cancels: 1, prepare: declined},
		{name: "a second Close", close: 2, cancels: 1, prepare: declined},
		{name: "an invite that no agent joined yet, which another run may approve", close: 1, prepare: func(t *testing.T, w *inviteWorld) *InviteRun { return w.started(t) }},
		{name: "after the publish", close: 1, prepare: func(t *testing.T, w *inviteWorld) *InviteRun {
			run, _ := w.matched(t)
			w.inv.setState(t, run.id, ownerv1.InviteState_INVITE_STATE_APPROVED)
			if err := run.AfterPublish(t.Context()); err != nil {
				t.Fatal(err)
			}
			return run
		}},
		{name: "a cancel that fails", close: 1, cancels: 1, wantErr: "ends at", prepare: func(t *testing.T, w *inviteWorld) *InviteRun {
			run := declined(t, w)
			w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
			}
			return run
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := newAgentAddWorld(t)
			run := tc.prepare(t, w)
			var err error
			for range tc.close {
				err = run.Close()
			}
			_, _, cancels := w.inv.snapshot()
			if len(cancels) != tc.cancels || (tc.cancels > 0 && cancels[0] != cancelled{run.id, ownerv1.CancelReason_CANCEL_REASON_OWNER}) {
				t.Errorf("the service took cancels %v, want %d with the reason OWNER", cancels, tc.cancels)
			}
			if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("Close = %v, want an error that says %q", err, tc.wantErr)
			}
		})
	}
	var none *InviteRun
	if err := none.Close(); err != nil {
		t.Errorf("Close of no run = %v, want nil", err)
	}
}

func (w *inviteWorld) opened(t *testing.T, run *InviteRun) *Opened {
	t.Helper()
	ctx := t.Context()
	w.agentJoins(t, run)
	stored, err := run.WaitJoined(ctx, w.clock.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("WaitJoined: %v\n%s", err, w.out)
	}
	joined, err := run.Admit(ctx, stored)
	if err != nil {
		t.Fatalf("Admit: %v\n%s", err, w.out)
	}
	opened, err := run.Open(ctx, stored, joined)
	if err != nil {
		t.Fatalf("Open: %v\n%s", err, w.out)
	}
	return opened
}

func (w *inviteWorld) misses(t *testing.T, id string) int {
	t.Helper()
	pins, err := join.OpenPins(w.paths.Owner, w.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	n, err := pins.Misses(id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWaitJoinedStopsAtItsBoundBeforeTheInviteEnds(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run := w.started(t)
	stored, err := run.WaitJoined(t.Context(), w.clock.Now().Add(3*time.Second))
	if !errors.Is(err, ErrStillWaiting) || stored != nil {
		t.Fatalf("WaitJoined = %v, %v, want no invite and %v", stored, err, ErrStillWaiting)
	}
	calls, _, cancels := w.inv.snapshot()
	if waits := strings.Count(strings.Join(calls, " "), "WaitInvite"); waits != 3 || len(cancels) != 0 {
		t.Errorf("the run called WaitInvite %d times and the service took cancels %v, want 3 calls, the last before the bound, and no cancel", waits, cancels)
	}
	if err := run.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
}

func TestAWaitThatItsTimeoutCutsBeforeTheBoundAsksAgain(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run := w.started(t)
	w.agentJoins(t, run)
	w.inv.waitCuts = 1
	stored, err := run.WaitJoined(t.Context(), w.clock.Now().Add(time.Second))
	if err != nil || stored.GetState() != ownerv1.InviteState_INVITE_STATE_JOINED {
		t.Fatalf("WaitJoined = %v, %v, want the joined invite\n%s", stored, err, w.out)
	}
	calls, _, _ := w.inv.snapshot()
	if waits := strings.Count(strings.Join(calls, " "), "WaitInvite"); waits != 2 {
		t.Errorf("the run called WaitInvite %d times, want 2, the cut one and the one that answered", waits)
	}
}

func TestCheckCountsOneWellFormedCodeThatDiffers(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	run := w.started(t)
	expected, err := run.Reveal(t.Context(), w.opened(t, run))
	if err != nil {
		t.Fatalf("Reveal: %v\n%s", err, w.out)
	}
	defer expected.Forget()
	var miss *MismatchError
	if _, err := run.Check(t.Context(), expected, []byte("ZZZZ-ZZZZ")); !errors.Is(err, join.ErrMismatch) || !errors.As(err, &miss) || miss.TriesLeft != join.MaxMisses-1 {
		t.Fatalf("Check of a code that differs = %v, want %v with %d tries left", err, join.ErrMismatch, join.MaxMisses-1)
	}
	if got := w.misses(t, run.id); got != 1 {
		t.Errorf("the pin store counts %d codes that differed, want 1", got)
	}
	if _, err := run.Check(t.Context(), expected, []byte("not a code")); !errors.Is(err, agentdoc.ErrTypo) {
		t.Fatalf("Check of a typo = %v, want %v", err, agentdoc.ErrTypo)
	}
	if got := w.misses(t, run.id); got != 1 {
		t.Errorf("the pin store counts %d codes that differed after a typo, want the 1 from before", got)
	}
}

func TestRevealForgetsTheNonceOnARefusal(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	other := otherDevice(t, w.headDoc(t))
	w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
	w.othersRevealFirst(t, other)
	run := w.started(t)
	opened := w.opened(t, run)
	if len(opened.nonce) == 0 {
		t.Fatal("Open returned an Opened with no nonce, so the test can't see it forgotten")
	}
	if expected, err := run.Reveal(t.Context(), opened); !errors.Is(err, errOtherDeviceFirst) || expected != nil {
		t.Fatalf("Reveal = %v, %v, want no code and %v", expected, err, errOtherDeviceFirst)
	}
	if opened.nonce != nil {
		t.Errorf("the Opened holds %d bytes of the nonce after Reveal refused, want none", len(opened.nonce))
	}
}
