package join

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const inviteSeed = 1

type joinStep struct {
	err     error
	hang    bool
	delay   time.Duration
	verdict ownerv1.UploadVerdict
	refusal ownerv1.Refusal
	state   ownerv1.InviteState
}

type getStep struct {
	err      error
	hang     bool
	state    ownerv1.InviteState
	reveals  []*ownerv1.InviteReveal
	payload  []byte
	noInvite bool
}

var (
	errDown = connect.NewError(connect.CodeUnavailable, "down")
	errAuth = connect.NewError(connect.CodeUnauthenticated, "token refused")

	joinStored    = joinStep{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, state: ownerv1.InviteState_INVITE_STATE_JOINED}
	joinDuplicate = joinStep{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, state: ownerv1.InviteState_INVITE_STATE_JOINED}
	joinDown      = joinStep{err: errDown}
	joinAuth      = joinStep{err: errAuth}

	getJoined    = getStep{state: ownerv1.InviteState_INVITE_STATE_JOINED, reveals: laptopFirst}
	getApproved  = getStep{state: ownerv1.InviteState_INVITE_STATE_APPROVED, reveals: laptopFirst}
	getCancelled = getStep{state: ownerv1.InviteState_INVITE_STATE_CANCELLED, reveals: laptopFirst}
	getDown      = getStep{err: errDown}
	getAuth      = getStep{err: errAuth}
)

var (
	laptopNonce, phoneNonce = bytes.Repeat([]byte{0x11}, agentdoc.NonceSize), bytes.Repeat([]byte{0x22}, agentdoc.NonceSize)

	laptopReveal = &ownerv1.InviteReveal{Device: "laptop", Reveal: laptopNonce}
	phoneReveal  = &ownerv1.InviteReveal{Device: "phone", Reveal: phoneNonce}
	laptopFirst  = []*ownerv1.InviteReveal{laptopReveal}
)

func inviteFor(t *testing.T, tenant string, expires uint64) []byte {
	t.Helper()
	commit := func(device string, nonce []byte) agentdoc.CommitEntry {
		c, err := agentdoc.Commitment(agentdoc.FlowAgentInvite, tenant, strings.Repeat("1f", 16), nonce, nil)
		if err != nil {
			t.Fatal(err)
		}
		return agentdoc.CommitEntry{Commit: c, Device: device}
	}
	raw, err := canon.Encode(&agentdoc.Invite{
		Agent: agentName, Expires: expires, InviteID: strings.Repeat("1f", 16), InviteKey: keyLine(edSigner(t, inviteSeed).PublicKey()),
		Tenant: tenant, TS: frozenTS, Commits: canon.NewList(commit("laptop", laptopNonce), commit("phone", phoneNonce)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func joinRefused(r ownerv1.Refusal) joinStep {
	return joinStep{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refusal: r}
}

// agentFake answers the nth call with the nth step, and every later call with the last. Like the coordination service, it
// refuses with a 401 a token that is not the invite key's, or whose procedure or kind does not match.
type agentFake struct {
	agentv1connect.UnimplementedAgentServiceHandler
	t         *testing.T
	inviteKey string

	mu       sync.Mutex
	invite   []byte
	joins    []joinStep
	gets     []getStep
	bodies   []*commonv1.Entry
	nJoins   int
	nGets    int
	signedBy map[string]int

	budgets      []time.Duration
	hangsTimedUp int
}

// maxGets is written out and not taken from the package, so that a cap raised in the code is caught.
const maxGets = 181

const hangLimit = time.Second

// hold holds a call until the caller gives up and fails it with the context's error. When the timer and the caller's end
// are both ready, the caller did give up, and select's random choice must not decide it.
func (f *agentFake) hold(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(hangLimit):
		if err := ctx.Err(); err != nil {
			return err
		}
		f.mu.Lock()
		f.hangsTimedUp++
		f.mu.Unlock()
		return connect.NewError(connect.CodeInternal, "the caller never gave up")
	}
}

// locked locks the fake for a test that reads its counts, because a handler that holds a call whose caller gave up may
// still be running.
func (f *agentFake) locked() func() {
	f.mu.Lock()
	return f.mu.Unlock
}

// noteBudget records how long ctx has left. A deadline that a stalled handler has already passed counts as 1 ns, so that 0
// means only that the client sent none.
func (f *agentFake) noteBudget(ctx context.Context) {
	var left time.Duration
	if dl, ok := ctx.Deadline(); ok {
		left = max(time.Until(dl), 1)
	}
	f.budgets = append(f.budgets, left)
}

func (f *agentFake) JoinInvite(ctx context.Context, req *agentv1.JoinInviteRequest) (*agentv1.JoinInviteResponse, error) {
	f.mu.Lock()
	f.noteBudget(ctx)
	f.bodies = append(f.bodies, &commonv1.Entry{Object: bytes.Clone(req.GetJoin().GetObject()), Sigs: cloneAll(req.GetJoin().GetSigs())})
	s := f.joins[min(f.nJoins, len(f.joins)-1)]
	f.nJoins++
	f.mu.Unlock()
	if s.hang {
		return nil, f.hold(ctx)
	}
	if s.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.delay):
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	resp := &agentv1.JoinInviteResponse{Verdict: s.verdict}
	if s.verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		resp.Refusal = &s.refusal
	} else {
		resp.State = &s.state
	}
	return resp, nil
}

func (f *agentFake) GetInvite(ctx context.Context, _ *agentv1.GetInviteRequest) (*agentv1.GetInviteResponse, error) {
	f.mu.Lock()
	f.noteBudget(ctx)
	f.nGets++
	if f.nGets > maxGets {
		f.t.Errorf("call %d of GetInvite, and a run reads at most %d times", f.nGets, maxGets)
	}
	s := f.gets[min(f.nGets-1, len(f.gets)-1)]
	invite := f.invite
	f.mu.Unlock()
	if s.hang {
		return nil, f.hold(ctx)
	}
	if s.err != nil {
		return nil, s.err
	}
	resp := &agentv1.GetInviteResponse{State: s.state, Reveals: s.reveals}
	if s.payload != nil {
		invite = s.payload
	}
	if !s.noInvite {
		resp.Invite = &commonv1.Signed{Payload: invite, Sig: []byte("not checked")}
	}
	return resp, nil
}

func cloneAll(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = bytes.Clone(b)
	}
	return out
}

func (f *agentFake) authorise(r *http.Request) bool {
	var key, proc string
	var call bool
	if h := r.Header.Get(readauth.CallHeader); h != "" {
		tok, err := readauth.ParseCall(h)
		if err != nil {
			return false
		}
		key, proc, call = tok.Claims().Key, tok.Claims().Proc, true
	} else if h := r.Header.Get(readauth.Header); h != "" {
		tok, err := readauth.Parse(h)
		if err != nil {
			return false
		}
		key, proc = tok.Claims().Key, tok.Claims().Proc
	} else {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signedBy[proc+" "+key]++
	switch {
	case key != f.inviteKey || proc != r.URL.Path:
		return false
	case proc == agentv1connect.AgentServiceJoinInviteProcedure:
		return call
	case proc == agentv1connect.AgentServiceGetInviteProcedure:
		return !call
	}
	return false
}

type testClock struct {
	mu    sync.Mutex
	now   time.Time
	step  time.Duration
	slept []time.Duration
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(cmp.Or(c.step, d))
	c.slept = append(c.slept, d)
	return nil
}

type agentWorld struct {
	t      *testing.T
	fake   *agentFake
	tok    Token
	text   string
	agent  ssh.Signer
	clock  *testClock
	out    bytes.Buffer
	bounds bounds
}

func newAgentWorld(t *testing.T, agent ssh.Signer, joins []joinStep, gets []getStep) *agentWorld {
	t.Helper()
	return agentWorldOf(t, agent, inviteFor(t, tenantID, frozenTS+uint64(InviteLife/time.Second)), joins, gets)
}

func agentWorldOf(t *testing.T, agent ssh.Signer, invite []byte, joins []joinStep, gets []getStep) *agentWorld {
	t.Helper()
	fake := &agentFake{
		t: t, invite: invite, joins: joins, gets: gets, inviteKey: ssh.FingerprintSHA256(edSigner(t, inviteSeed).PublicKey()), signedBy: map[string]int{},
	}
	server := wire.NewServer()
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), fake)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fake.authorise(r) {
			http.Error(w, "no token of the invite key for this procedure", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	acct, err := keys.AccountOf(tenantID, ts.URL, svc.LeafPin(ts.Certificate().Raw).String())
	if err != nil {
		t.Fatal(err)
	}
	tok := Token{tokenBody{
		name: agentName, acct: acct, inviteID: strings.Repeat("1f", 16), inviteHash: sha256.Sum256(invite),
		secret: newSecret(bytes.Repeat([]byte{inviteSeed}, 32)), version: headVersion, hash: "sha256:" + strings.Repeat("ab", 32),
	}}
	text, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return &agentWorld{t: t, fake: fake, tok: tok, text: text, agent: agent, clock: &testClock{now: frozen}}
}

func (w *agentWorld) join() (Result, error) {
	w.t.Helper()
	return w.joinWith(w.t.Context())
}

func (w *agentWorld) joinWith(ctx context.Context) (Result, error) {
	w.t.Helper()
	return Join(ctx, w.agent, JoinInput{Token: w.text, Out: &w.out, Now: w.clock.Now, Sleep: w.clock.Sleep, bounds: w.bounds})
}

func (w *agentWorld) shown(device string, nonce []byte) string {
	w.t.Helper()
	c, err := agentdoc.InviteCode(tenantID, w.tok.inviteID, device, w.agent.PublicKey(), nonce)
	if err != nil {
		w.t.Fatal(err)
	}
	return PairingLine(c, device)
}

func (w *agentWorld) code() string { return w.shown("laptop", laptopNonce) }

func TestJoinRetriesSendTheSameSignedBytes(t *testing.T) {
	w := newAgentWorld(t, edSigner(t, 9), []joinStep{joinDown, joinStored}, []getStep{getApproved})
	if _, err := w.join(); err != nil {
		t.Fatal(err)
	}
	if len(w.fake.bodies) != 2 {
		t.Fatalf("JoinInvite was called %d times, want 2", len(w.fake.bodies))
	}
	first, second := w.fake.bodies[0], w.fake.bodies[1]
	if !bytes.Equal(first.GetObject(), second.GetObject()) || len(first.GetSigs()) != 2 || !bytes.Equal(bytes.Join(first.GetSigs(), nil), bytes.Join(second.GetSigs(), nil)) {
		t.Error("the 2 sends of the join differ")
	}
	doc, err := agentdoc.DecodeJoin(first.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Tenant != tenantID || doc.InviteID != w.tok.inviteID || doc.AgentKey != keyLine(w.agent.PublicKey()) {
		t.Errorf("the join names tenant %s, invite %s and key %s, want the token's and the machine's", doc.Tenant, doc.InviteID, doc.AgentKey)
	}
}

func TestJoinGivesUpAfterFourSendsThatGetNoAnswer(t *testing.T) {
	w := newAgentWorld(t, edSigner(t, 9), []joinStep{joinDown}, []getStep{getApproved})
	_, err := w.join()
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("got %v, want the error of the service that is down", err)
	}
	if w.fake.nJoins != maxJoinCalls || len(w.clock.slept) != maxJoinCalls-1 || w.fake.nGets != 0 || w.out.Len() != 0 {
		t.Errorf("%d sends, %d waits, %d reads and %d bytes shown, want %d, %d, 0 and 0", w.fake.nJoins, len(w.clock.slept), w.fake.nGets, w.out.Len(), maxJoinCalls, maxJoinCalls-1)
	}
}

func TestAJoinOfACancelledInviteShowsNoCode(t *testing.T) {
	for name, join := range map[string]joinStep{
		"a stale join":    joinRefused(ownerv1.Refusal_REFUSAL_STALE),
		"a refused token": joinAuth,
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t, edSigner(t, 9), []joinStep{join}, []getStep{getCancelled})
			if _, err := w.join(); !errors.Is(err, ErrTokenUsed) {
				t.Errorf("got %v, want %v", err, ErrTokenUsed)
			}
			if strings.Contains(w.out.String(), w.code()) {
				t.Errorf("the pairing code was shown for a cancelled invite: %q", w.out.String())
			}
		})
	}
}

func TestTheAnswerToTheJoinDecidesWhetherTheCodeIsShown(t *testing.T) {
	keysByType := agentKeys(t)
	for _, row := range []struct {
		name    string
		agent   ssh.Signer
		joins   []joinStep
		gets    []getStep
		wantErr error
	}{
		{"stored, with an ed25519 key", keysByType["ed25519"], []joinStep{joinStored}, []getStep{getJoined, getApproved}, nil},
		{"stored, with an ECDSA key", keysByType["ecdsa"], []joinStep{joinStored}, []getStep{getJoined, getApproved}, nil},
		{"a duplicate of the stored join", keysByType["ed25519"], []joinStep{joinDuplicate}, []getStep{getJoined, getApproved}, nil},
		{"stale, and the invite is joined", keysByType["ed25519"], []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_STALE)}, []getStep{getJoined, getJoined, getApproved}, nil},
		{"stale, and the invite is approved already", keysByType["ed25519"], []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_STALE)}, []getStep{getApproved}, ErrAlreadyApproved},
		{"stale, and the invite has expired", keysByType["ed25519"], []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_STALE)}, []getStep{{state: ownerv1.InviteState_INVITE_STATE_EXPIRED}}, ErrTokenExpired},
		{"a refused token and a refused read", keysByType["ed25519"], []joinStep{joinAuth}, []getStep{getAuth}, ErrTokenExpired},
		{"another refusal", keysByType["ed25519"], []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_SCOPE)}, []getStep{getApproved}, ErrJoinRefused},
		{"a window refusal", keysByType["ed25519"], []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_WINDOW)}, []getStep{getApproved}, ErrJoinRefused},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newAgentWorld(t, row.agent, row.joins, row.gets)
			res, err := w.join()
			shown := strings.Contains(w.out.String(), w.code())
			if !errors.Is(err, row.wantErr) || shown != (row.wantErr == nil) {
				t.Fatalf("got %v with the code shown %v, want %v and shown %v", err, shown, row.wantErr, row.wantErr == nil)
			}
			if row.wantErr == nil {
				if w.out.String() != w.code() {
					t.Errorf("the machine said %q, want %q", w.out.String(), w.code())
				}
				_, hash := w.tok.Anchor()
				if res.Agent != agentName || res.Tenant != tenantID || res.Service.URL() != w.tok.acct.URL || res.AnchorVersion != headVersion || res.AnchorHash != hash {
					t.Errorf("the result is %+v, want the token's agent, tenant, service and anchor", res)
				}
			}
			if errors.Is(err, ErrJoinRefused) && w.fake.nGets != 0 {
				t.Errorf("a refused join was followed by %d reads of the invite", w.fake.nGets)
			}
		})
	}
}

func TestTheAgentsWaitForTheApprovalEnds(t *testing.T) {
	refused := func(c connect.Code) getStep { return getStep{err: connect.NewError(c, "refused")} }
	for _, row := range []struct {
		name      string
		invite    []byte
		gets      []getStep
		bounds    bounds
		step      time.Duration
		wantErr   error
		wantCode  connect.Code
		wantReads int // -1 for a row whose reads are not counted, because a held read's handler may not have run yet
		wantWaits int
	}{
		{name: "approved after 3 reads", gets: []getStep{getJoined, getJoined, getApproved}, wantReads: 3, wantWaits: 2},
		{name: "approved after a read with no answer", gets: []getStep{getDown, getApproved}, wantReads: 2, wantWaits: 1},
		{name: "cancelled", gets: []getStep{getJoined, getCancelled}, wantErr: ErrCancelled, wantReads: 2, wantWaits: 1},
		{name: "expired", gets: []getStep{getJoined, getAuth}, wantErr: ErrTokenExpired, wantReads: 2, wantWaits: 1},
		{name: "joined for ever, and a clock that stands still", gets: []getStep{getJoined}, step: time.Millisecond, wantErr: ErrNotDecided,
			wantReads: maxStateCalls, wantWaits: maxStateCalls - 1},
		{name: "joined for ever, and a clock that runs 5 minutes a wait", gets: []getStep{getJoined}, step: 5 * time.Minute, wantErr: ErrNotDecided,
			wantReads: 3, wantWaits: 3},
		{name: "joined for ever, and an invite that expires before the run's life ends", invite: inviteFor(t, tenantID, frozenTS+60),
			gets: []getStep{getJoined}, wantErr: ErrNotDecided, wantReads: 18, wantWaits: 18},
		{name: "permission denied", gets: []getStep{getJoined, refused(connect.CodePermissionDenied)}, wantCode: connect.CodePermissionDenied, wantReads: 2, wantWaits: 1},
		{name: "invalid argument", gets: []getStep{getJoined, refused(connect.CodeInvalidArgument)}, wantCode: connect.CodeInvalidArgument, wantReads: 2, wantWaits: 1},
		{name: "not found", gets: []getStep{getJoined, refused(connect.CodeNotFound)}, wantCode: connect.CodeNotFound, wantReads: 2, wantWaits: 1},
		{name: "an internal error for ever", gets: []getStep{{err: connect.NewError(connect.CodeInternal, "broken")}}, bounds: bounds{maxStateCalls: 3},
			wantErr: ErrStateUnread, wantCode: connect.CodeInternal, wantReads: 3, wantWaits: 2},
		{name: "a read that never gets an answer", gets: []getStep{{hang: true}}, bounds: bounds{readTimeout: 50 * time.Millisecond, maxStateCalls: 3},
			wantErr: ErrStateUnread, wantCode: connect.CodeDeadlineExceeded, wantReads: -1, wantWaits: 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			invite := row.invite
			if invite == nil {
				invite = inviteFor(t, tenantID, frozenTS+uint64(InviteLife/time.Second))
			}
			w := agentWorldOf(t, edSigner(t, 9), invite, []joinStep{joinStored}, row.gets)
			w.bounds, w.clock.step = row.bounds, row.step
			_, err := w.join()
			switch {
			case row.wantErr != nil && !errors.Is(err, row.wantErr):
				t.Errorf("got %v, want %v", err, row.wantErr)
			case row.wantErr == nil && row.wantCode != 0 && (err == nil || errors.Is(err, ErrNotDecided)):
				t.Errorf("got %v, want the service's refusal and not %v", err, ErrNotDecided)
			case row.wantErr == nil && row.wantCode == 0 && err != nil:
				t.Errorf("got %v, want no error", err)
			}
			if row.wantCode != 0 && connect.CodeOf(err) != row.wantCode {
				t.Errorf("the error holds code %v, want %v: %v", connect.CodeOf(err), row.wantCode, err)
			}
			defer w.fake.locked()()
			if (w.fake.nGets != row.wantReads && row.wantReads >= 0) || len(w.clock.slept) != row.wantWaits {
				t.Errorf("%d reads and %d waits, want %d and %d", w.fake.nGets, len(w.clock.slept), row.wantReads, row.wantWaits)
			}
			if w.fake.hangsTimedUp != 0 {
				t.Errorf("%d held calls were left to the fake's timer, so the run never gave up on them", w.fake.hangsTimedUp)
			}
			for _, d := range w.clock.slept {
				if d != pollEvery {
					t.Fatalf("a wait of %v, want %v", d, pollEvery)
				}
			}
		})
	}
}

func TestAShortLimitOnReadsDoesNotHoldTheSend(t *testing.T) {
	slow := joinStored
	slow.delay = 200 * time.Millisecond
	w := newAgentWorld(t, edSigner(t, 9), []joinStep{slow}, []getStep{getApproved})
	w.bounds = bounds{readTimeout: 50 * time.Millisecond}
	if _, err := w.join(); err != nil {
		t.Fatal(err)
	}
	// The read that follows the send may overrun its 50 ms on a loaded machine and cost a wait of pollEvery, so the test
	// counts only the sends and the waits that follow a send.
	unlock := w.fake.locked()
	sends := w.fake.nJoins
	unlock()
	if sends != 1 {
		t.Errorf("%d sends, want 1", sends)
	}
	for _, d := range w.clock.slept {
		if d == retryEvery {
			t.Errorf("a wait of %v, which only a send that was given up on is followed by (%v)", d, w.clock.slept)
		}
	}
}

func TestASendThatGetsNoAnswerIsHeldUnderTheClockWindow(t *testing.T) {
	const limit = 100 * time.Millisecond
	w := newAgentWorld(t, edSigner(t, 9), []joinStep{{hang: true}}, []getStep{getApproved})
	w.bounds = bounds{sendTimeout: limit}
	if _, err := w.join(); connect.CodeOf(err) != connect.CodeDeadlineExceeded {
		t.Fatalf("got %v, want the deadline of a send that was never answered", err)
	}
	if len(w.clock.slept) != maxJoinCalls-1 {
		t.Fatalf("%d waits, want %d, 1 after each send but the last", len(w.clock.slept), maxJoinCalls-1)
	}
	for _, d := range w.clock.slept {
		if d != retryEvery {
			t.Errorf("a wait of %v, want %v", d, retryEvery)
		}
	}
	defer w.fake.locked()()
	if w.fake.hangsTimedUp != 0 {
		t.Fatalf("%d held sends were left to the fake's timer, so the run never gave up on them", w.fake.hangsTimedUp)
	}
	for i, body := range w.fake.bodies {
		if !bytes.Equal(w.fake.bodies[0].GetObject(), body.GetObject()) {
			t.Errorf("send %d is another join than the first", i+1)
		}
	}
	for i, left := range w.fake.budgets {
		if left <= 0 || left > limit {
			t.Errorf("call %d had %v left when it arrived, want between 0 and the call timeout %v", i+1, left, limit)
		}
	}
}

func TestTheSendsOfOneJoinFitTheClockWindow(t *testing.T) {
	longest := maxJoinCalls*callTimeout + (maxJoinCalls-1)*retryEvery
	if err := agentdoc.CheckWindow(frozenTS, frozen.Add(longest)); err != nil {
		t.Errorf("the last send of a join dated %d starts %v later: %v", frozenTS, longest, err)
	}
}

func TestAWindowRefusalAfterAResendAdvisesNoRerun(t *testing.T) {
	for _, row := range []struct {
		name       string
		joins      []joinStep
		wantRerun  bool
		wantSends  int
		wantAdvice string
	}{
		{"on the first send", []joinStep{joinRefused(ownerv1.Refusal_REFUSAL_WINDOW)}, true, 1, "Check that this machine's clock is right"},
		{"after a send that got no answer", []joinStep{joinDown, joinRefused(ownerv1.Refusal_REFUSAL_WINDOW)}, false, 2, "Ask your owner for a new token"},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newAgentWorld(t, edSigner(t, 9), row.joins, []getStep{getApproved})
			_, err := w.join()
			if !errors.Is(err, ErrJoinRefused) || w.fake.nJoins != row.wantSends {
				t.Fatalf("got %v after %d sends, want %v after %d", err, w.fake.nJoins, ErrJoinRefused, row.wantSends)
			}
			if got := strings.Contains(err.Error(), "same token"); got != row.wantRerun || !strings.Contains(err.Error(), row.wantAdvice) {
				t.Errorf("the advice is %q, want a rerun with the same token: %v, and %q", err, row.wantRerun, row.wantAdvice)
			}
		})
	}
}

func TestAnInterruptedWaitSaysThatTheTokenIsUsedUp(t *testing.T) {
	for _, row := range []struct {
		name string
		gets []getStep
		// cancelOn is the wait on which the test cancels the context, or 0 to cancel while a read is held.
		cancelOn int
		// wantWaits is how many waits the run makes: a cancelled read must end the run itself, not leave it to the next wait.
		wantWaits int
	}{
		{"between 2 reads", []getStep{getJoined}, 2, 2},
		{"in a read", []getStep{getJoined, {hang: true}}, 0, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newAgentWorld(t, edSigner(t, 9), []joinStep{joinStored}, row.gets)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			waits := 0
			in := JoinInput{Token: w.text, Out: &w.out, Now: w.clock.Now, bounds: w.bounds, Sleep: func(ctx context.Context, d time.Duration) error {
				waits++
				if waits == row.cancelOn {
					cancel()
				}
				if row.cancelOn == 0 && waits == 1 {
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				return w.clock.Sleep(ctx, d)
			}}
			_, err := Join(ctx, w.agent, in)
			if !errors.Is(err, ErrWaitInterrupted) || !errors.Is(err, context.Canceled) || errors.Is(err, ErrTokenUsed) {
				t.Errorf("got %v, want %v around %v and not %v", err, ErrWaitInterrupted, context.Canceled, ErrTokenUsed)
			}
			if waits != row.wantWaits {
				t.Errorf("%d waits, want %d", waits, row.wantWaits)
			}
		})
	}
}

func TestJoinForgetsTheSecretOnEveryReturn(t *testing.T) {
	invite := edSigner(t, inviteSeed)
	for _, row := range []struct {
		name     string
		agent    ssh.Signer
		gets     []getStep
		wantErr  error
		wantSent bool
	}{
		{"approved", edSigner(t, 9), []getStep{getApproved}, nil, true},
		{"cancelled", edSigner(t, 9), []getStep{getCancelled}, ErrCancelled, true},
		{"the machine's key is the invite key", invite, []getStep{getApproved}, ErrAgentKeyIsInviteKey, false},
		{"no key", nil, []getStep{getApproved}, errJoinInput, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newAgentWorld(t, edSigner(t, 9), []joinStep{joinStored}, row.gets)
			tok, err := DecodeToken(w.text)
			if err != nil {
				t.Fatal(err)
			}
			in := JoinInput{Token: w.text, Out: &w.out, Now: w.clock.Now, Sleep: w.clock.Sleep}
			if _, err := joinWith(t.Context(), tok, row.agent, in); !errors.Is(err, row.wantErr) || (row.wantErr != nil) != (err != nil) {
				t.Errorf("joinWith gave %v, want %v", err, row.wantErr)
			}
			if sent := w.fake.nJoins+w.fake.nGets > 0; sent != row.wantSent || (!row.wantSent && w.out.Len() != 0) {
				t.Errorf("the service saw %d sends and %d reads and %d bytes were shown, want a call: %v", w.fake.nJoins, w.fake.nGets, w.out.Len(), row.wantSent)
			}
			if _, err := tok.secret.get(); !errors.Is(err, ErrForgotten) {
				t.Errorf("the token's secret is still held after the join returned (%v)", err)
			}
		})
	}
}

func TestTheAgentShowsACodeOnlyForARevealThatMeetsItsCommitment(t *testing.T) {
	joined := func(reveals ...*ownerv1.InviteReveal) getStep {
		return getStep{state: ownerv1.InviteState_INVITE_STATE_JOINED, reveals: reveals}
	}
	approved := getStep{state: ownerv1.InviteState_INVITE_STATE_APPROVED}
	missed := &ownerv1.InviteReveal{Device: "laptop", Reveal: bytes.Repeat([]byte{0x33}, agentdoc.NonceSize)}
	tablet := &ownerv1.InviteReveal{Device: "tablet", Reveal: laptopNonce}
	life := frozenTS + uint64(InviteLife/time.Second)
	for _, row := range []struct {
		name    string
		invite  []byte
		gets    []getStep
		wantErr error
		shows   *ownerv1.InviteReveal
		reads   int
	}{
		{name: "the invite bytes are not the token's INVITE_HASH", wantErr: bundle.ErrChain,
			gets: []getStep{{state: ownerv1.InviteState_INVITE_STATE_JOINED, reveals: laptopFirst, payload: inviteFor(t, tenantID, life-1)}}},
		{name: "the invite bytes are over 4,096", wantErr: ErrBadAnswer, reads: 1,
			gets: []getStep{{state: ownerv1.InviteState_INVITE_STATE_JOINED, reveals: laptopFirst, payload: bytes.Repeat([]byte("x"), agentdoc.MaxInvite+1)}}},
		{name: "an invite approved already when its reveal is first served", gets: []getStep{{state: ownerv1.InviteState_INVITE_STATE_APPROVED, reveals: laptopFirst}}},
		{name: "the invite is the token's bytes for another tenant", invite: inviteFor(t, otherTenant, life), gets: []getStep{getJoined}, wantErr: bundle.ErrScope},
		{name: "no reveal yet, then laptop's", gets: []getStep{joined(), joined(laptopReveal), approved}, shows: laptopReveal},
		{name: "the first reveal names a device that commits lacks", gets: []getStep{joined(tablet, laptopReveal)}, wantErr: agentdoc.ErrCommit},
		{name: "the first reveal misses its commit, and a good one is after it", gets: []getStep{joined(missed, phoneReveal)}, wantErr: agentdoc.ErrCommit},
		{name: "laptop's good reveal, then phone's good reveal", gets: []getStep{joined(laptopReveal, phoneReveal), approved}, shows: laptopReveal},
		{name: "the served order changes after a reveal was taken", gets: []getStep{joined(laptopReveal), joined(phoneReveal, laptopReveal), approved}, shows: laptopReveal},
		{name: "GetInvite serves no invite", wantErr: ErrNoServedInvite,
			gets: []getStep{{state: ownerv1.InviteState_INVITE_STATE_JOINED, reveals: laptopFirst, noInvite: true}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			invite := row.invite
			if invite == nil {
				invite = inviteFor(t, tenantID, life)
			}
			w := agentWorldOf(t, edSigner(t, 9), invite, []joinStep{joinStored}, row.gets)
			_, err := w.join()
			if !errors.Is(err, row.wantErr) || (row.wantErr == nil) != (err == nil) {
				t.Fatalf("got %v, want %v", err, row.wantErr)
			}
			if row.reads != 0 {
				unlock := w.fake.locked()
				reads := w.fake.nGets
				unlock()
				if reads != row.reads {
					t.Errorf("the run read GetInvite %d times, want %d", reads, row.reads)
				}
			}
			want := ""
			if row.shows != nil {
				want = w.shown(row.shows.GetDevice(), row.shows.GetReveal())
			}
			if got := w.out.String(); got != want {
				t.Errorf("the machine showed %q, want %q", got, want)
			}
		})
	}
}
