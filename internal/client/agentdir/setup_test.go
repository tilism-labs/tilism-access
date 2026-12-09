package agentdir

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/ownerwarn"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	testAgentName = "web-agent"
	maxSleeps     = 200
)

type ownerSide struct {
	agentv1connect.UnimplementedAgentServiceHandler
	admin ssh.Signer
	read  policydoc.ReadKey

	mu      sync.Mutex
	docs    map[uint64]policydoc.Signed
	reader  string
	state   ownerv1.InviteState
	first   []byte
	joins   [][]byte
	gets    int
	invite  []byte
	reveals []*ownerv1.InviteReveal

	grants          []policydoc.Grant
	afterJoin       ownerv1.InviteState
	refuseJoinToken bool
}

func (s *ownerSide) JoinInvite(_ context.Context, req *agentv1.JoinInviteRequest) (*agentv1.JoinInviteResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := bytes.Clone(req.GetJoin().GetObject())
	s.joins = append(s.joins, body)
	if s.refuseJoinToken {
		return nil, connect.NewError(connect.CodeUnauthenticated, "token refused")
	}
	verdict, joined, stale := ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, ownerv1.InviteState_INVITE_STATE_JOINED, ownerv1.Refusal_REFUSAL_STALE
	switch {
	case s.first == nil:
		s.first, s.state = body, joined
		if s.afterJoin != ownerv1.InviteState_INVITE_STATE_UNSPECIFIED {
			s.state = s.afterJoin
		}
	case bytes.Equal(body, s.first):
		verdict = ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
	default:
		s.state = ownerv1.InviteState_INVITE_STATE_CANCELLED
		return &agentv1.JoinInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &stale}, nil
	}
	// The answer says joined even for an owner who approves at once, because the owner can only approve a join that is stored.
	return &agentv1.JoinInviteResponse{Verdict: verdict, State: &joined}, nil
}

func (s *ownerSide) GetInvite(context.Context, *agentv1.GetInviteRequest) (*agentv1.GetInviteResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	return &agentv1.GetInviteResponse{State: s.state, Invite: &commonv1.Signed{Payload: s.invite, Sig: []byte("not checked")}, Reveals: s.reveals}, nil
}

func (s *ownerSide) setReveals(reveals []*ownerv1.InviteReveal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reveals = reveals
}

func (s *ownerSide) GetPolicy(_ context.Context, req *agentv1.AgentServiceGetPolicyRequest) (*agentv1.AgentServiceGetPolicyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[req.GetVersion()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no such version")
	}
	return &agentv1.AgentServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: d.Doc, Sigs: d.Sigs}}, nil
}

func (s *ownerSide) readsAllowed(r *http.Request) bool {
	tok, err := readauth.Parse(r.Header.Get(readauth.Header))
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reader != "" && tok.Claims().Key == s.reader
}

func (s *ownerSide) setState(state ownerv1.InviteState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
}

func (s *ownerSide) snapshot() (joins [][]byte, state ownerv1.InviteState, reads int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.joins...), s.state, s.gets
}

func (s *ownerSide) publish(t *testing.T, agent ssh.PublicKey, withAgent bool) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.baseDoc(t, 2)
	d.Previous = policydoc.Hash(s.docs[1].Doc)
	if withAgent {
		d.Agents = mustEntries(t, policydoc.Entry[policydoc.Agent]{Name: testAgentName, Value: policydoc.Agent{Key: keyLine(agent)}})
		if len(s.grants) > 0 {
			d.Grants = policydoc.NewList(s.grants...)
		}
	}
	s.docs[2] = s.sign(t, d)
	s.reader = ssh.FingerprintSHA256(agent)
}

func (s *ownerSide) baseDoc(t *testing.T, version uint64) *policydoc.Doc {
	t.Helper()
	return &policydoc.Doc{
		Tenant: testTenant, Version: version, Expires: time.Now().Add(24 * time.Hour).Unix(),
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(s.admin.PublicKey()), Label: "mac", Kind: "software"}),
		AdminThreshold: 1, ReadKeys: policydoc.NewList(s.read),
		Hosts: mustEntries(t, policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}}),
	}
}

func (s *ownerSide) sign(t *testing.T, d *policydoc.Doc) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s.admin, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}
}

type setupWorld struct {
	t           *testing.T
	owner       *ownerSide
	acct        keys.Account
	head        policydoc.Parsed
	v           sigdoc.Verifier
	seal        *ecdh.PrivateKey
	reveal      *ownerv1.InviteReveal
	dir         string
	base        string
	store       *secretstoretest.Fake
	out         bytes.Buffer
	sleeps      []time.Duration
	onWait      func(total time.Duration)
	serveHolder func(context.Context, string, ssh.PublicKey, []byte) error
	ca          calayout.Layout
}

func cleanCALayout(t *testing.T, root string) calayout.Layout {
	t.Helper()
	l := calayout.Layout{
		StateDir: filepath.Join(root, "var-lib", calayout.User), ConfigDir: filepath.Join(root, "etc", calayout.User),
		UnitDir: filepath.Join(root, "units"), Passwd: filepath.Join(root, "passwd"), Group: filepath.Join(root, "group"),
	}
	for path, text := range map[string]string{l.Passwd: "root:x:0:0:root:/root:/bin/sh\n", l.Group: "root:x:0:\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func newSetupWorld(t *testing.T) *setupWorld {
	t.Helper()
	adminPriv, _ := freshKey(t)
	admin, err := ssh.NewSignerFromKey(adminPriv)
	if err != nil {
		t.Fatal(err)
	}
	readPub := sshsigtest.P384("agentdir read key").PublicKey()
	seal, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	read := policydoc.ReadKey{Key: keyLine(readPub), Device: "mac", SealKey: base64.StdEncoding.EncodeToString(seal.PublicKey().Bytes())}
	owner := &ownerSide{admin: admin, read: read, docs: map[uint64]policydoc.Signed{}, state: ownerv1.InviteState_INVITE_STATE_OPEN}
	owner.docs[1] = owner.sign(t, owner.baseDoc(t, 1))
	server := wire.NewServer()
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), owner)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == agentv1connect.AgentServiceGetPolicyProcedure && !owner.readsAllowed(r) {
			http.Error(w, "no agent of this key", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	acct, err := keys.AccountOf(testTenant, ts.URL, svc.LeafPin(ts.Certificate().Raw).String())
	if err != nil {
		t.Fatal(err)
	}
	w := &setupWorld{t: t, owner: owner, acct: acct, dir: privateScratch(t), base: t.TempDir(), store: secretstoretest.New(t, "fake-store"),
		serveHolder: keystest.ServeLoginHolder(t, nil), seal: seal}
	w.ca = cleanCALayout(t, t.TempDir())
	v, err := daemon.OpenVerifier(t.Context(), filepath.Join(privateScratch(t), "verifier"))
	if err != nil {
		t.Fatal(err)
	}
	w.v = v
	verified, err := v.VerifyAll(t.Context(), []ssh.PublicKey{admin.PublicKey()}, policydoc.Namespace, owner.docs[1].Doc, owner.docs[1].Sigs, 1)
	if err != nil {
		t.Fatal(err)
	}
	if w.head, err = policydoc.Parse(verified); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *setupWorld) token(seed byte) string {
	w.t.Helper()
	random := bytes.NewReader(append(bytes.Repeat([]byte{seed}, 16), bytes.Repeat([]byte{seed}, 32)...))
	p, err := join.NewInvite(random, time.Now(), testTenant, testAgentName, w.head)
	if err != nil {
		w.t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.owner.admin, agentdoc.NamespaceInvite, p.Document())
	if err != nil {
		w.t.Fatal(err)
	}
	verified, err := agentdoc.VerifyInvite(w.t.Context(), w.v, []ssh.PublicKey{w.owner.admin.PublicKey()}, testTenant, p.Document(), sig)
	if err != nil {
		w.t.Fatal(err)
	}
	nonce, err := agentdoc.OpenInvite(verified, w.head.Doc(), w.owner.read.Device, w.seal, p.Seal())
	if err != nil {
		w.t.Fatal(err)
	}
	w.reveal = &ownerv1.InviteReveal{Device: w.owner.read.Device, Reveal: nonce}
	w.owner.mu.Lock()
	w.owner.invite, w.owner.reveals = p.Document(), []*ownerv1.InviteReveal{w.reveal}
	w.owner.mu.Unlock()
	tok, err := p.Token(w.acct)
	if err != nil {
		w.t.Fatal(err)
	}
	text, err := tok.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	return text
}

func (w *setupWorld) tokenFile(text string) string {
	w.t.Helper()
	path := filepath.Join(w.base, "token")
	if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return path
}

func (w *setupWorld) sleep(ctx context.Context, d time.Duration) error {
	w.sleeps = append(w.sleeps, d)
	if len(w.sleeps) > maxSleeps {
		w.t.Fatalf("the setup waited %d times and was still waiting", len(w.sleeps))
	}
	if w.onWait != nil {
		w.onWait(w.waited())
	}
	return ctx.Err()
}

func (w *setupWorld) waited() time.Duration {
	var total time.Duration
	for _, d := range w.sleeps {
		total += d
	}
	return total
}

func (w *setupWorld) run(terminal bool, stdin string, args ...string) error {
	w.t.Helper()
	return w.runWith(w.t.Context(), terminal, stdin, args...)
}

func (w *setupWorld) runWith(ctx context.Context, terminal bool, stdin string, args ...string) error {
	w.t.Helper()
	admin := keys.Admin{Stores: w.store, Now: time.Now, Getenv: func(string) string { return "" }, Terminal: terminal, Out: &w.out, Err: io.Discard}
	admin.StartLoginAgent = w.serveHolder
	m := machine.New(func(k string) string {
		if k == "HOME" || k == "XDG_CONFIG_HOME" {
			return w.base
		}
		return ""
	})
	m.AgentDir, m.State = w.dir, filepath.Join(w.base, "owner")
	m.In, m.Out, m.Terminal = strings.NewReader(stdin), &w.out, terminal
	m.Setups[machine.Agent] = Setup{Admin: admin, sleep: w.sleep, exe: setupExe, caLayout: &w.ca}.Run
	m.IsAgentToken = IsAgentToken
	return m.Init(ctx, args)
}

const setupExe = "/usr/local/bin/tilism"

func (w *setupWorld) state() machine.State {
	w.t.Helper()
	m := machine.New(func(k string) string {
		if k == "HOME" || k == "XDG_CONFIG_HOME" {
			return w.base
		}
		return ""
	})
	stored, err := m.Stored()
	if err != nil {
		w.t.Fatal(err)
	}
	return stored[machine.Agent]
}

func (w *setupWorld) record() Record {
	w.t.Helper()
	rec, err := Load(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	return rec
}

func (w *setupWorld) code(text string) string {
	w.t.Helper()
	tok, err := join.DecodeToken(text)
	if err != nil {
		w.t.Fatal(err)
	}
	pub, err := names.KeyLine(w.record().Key)
	if err != nil {
		w.t.Fatal(err)
	}
	code, err := agentdoc.InviteCode(testTenant, tok.InviteID(), w.reveal.GetDevice(), pub, w.reveal.GetReveal())
	if err != nil {
		w.t.Fatal(err)
	}
	return join.PairingLine(code, w.reveal.GetDevice())
}

func (w *setupWorld) agentKey() ssh.PublicKey {
	w.t.Helper()
	pub, err := names.KeyLine(w.record().Key)
	if err != nil {
		w.t.Fatal(err)
	}
	return pub
}

func isWaiting(err error) bool { return errors.Is(err, machine.ErrSetupWaiting) }

func TestInitAgentShowsNoCodeUnlessItsJoinStood(t *testing.T) {
	tests := []struct {
		name string
		prep func(o *ownerSide)
	}{
		{"another machine joined first, so this join is stale and the invite is cancelled", func(o *ownerSide) {
			o.first, o.state = []byte("another machine's join"), ownerv1.InviteState_INVITE_STATE_JOINED
		}},
		{"the invite key's token is refused and the invite is cancelled", func(o *ownerSide) {
			o.refuseJoinToken, o.state = true, ownerv1.InviteState_INVITE_STATE_CANCELLED
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSetupWorld(t)
			tc.prep(w.owner)
			text := w.token(1)
			err := w.run(false, "", "agent", "--token-file", w.tokenFile(text))
			if err == nil || isWaiting(err) {
				t.Fatalf("init agent = %v, want a refusal that is not a wait", err)
			}
			if code := w.code(text); strings.Contains(w.out.String(), code) {
				t.Errorf("the pairing code %s was shown for a join that did not stand:\n%s", code, w.out.String())
			}
			if w.record().Joined() {
				t.Error("agent.json records a join that did not stand")
			}
			if got := w.state(); got != machine.Started {
				t.Errorf("the mode is %q, want %q", got, machine.Started)
			}
		})
	}
}

func TestInitAgentForgetsAnInviteThatItsOwnerCancelled(t *testing.T) {
	w := newSetupWorld(t)
	w.owner.afterJoin = ownerv1.InviteState_INVITE_STATE_CANCELLED
	err := w.run(false, "", "agent", "--token-file", w.tokenFile(w.token(1)))
	if !errors.Is(err, join.ErrCancelled) {
		t.Fatalf("init agent = %v, want %v", err, join.ErrCancelled)
	}
	if rec := w.record(); rec.Joined() || rec.Key == "" {
		t.Errorf("agent.json after a cancelled invite is %+v, want the key and no join", rec)
	}
	if err := w.run(false, "", "agent"); !isWaiting(err) || w.state() != machine.NotJoined {
		t.Errorf("init agent with no token = %v and the mode is %q, want a wait and %q", err, w.state(), machine.NotJoined)
	}
}

func TestInitAgentSendsOneJoinPerInvite(t *testing.T) {
	w := newSetupWorld(t)
	text := w.token(1)
	for run := 1; run <= 2; run++ {
		if err := w.run(false, "", "agent", "--token-file", w.tokenFile(text)); !isWaiting(err) {
			t.Fatalf("run %d of init agent = %v, want a wait for the owner", run, err)
		}
	}
	joins, state, _ := w.owner.snapshot()
	if len(joins) != 1 || state != ownerv1.InviteState_INVITE_STATE_JOINED {
		t.Errorf("the service saw %d joins and holds the invite as %s, want 1 and JOINED", len(joins), state)
	}
	if code := w.code(text); strings.Count(w.out.String(), code) != 2 {
		t.Errorf("the pairing code %s was shown %d times, want 1 for each of the 2 runs:\n%s", code, strings.Count(w.out.String(), code), w.out.String())
	}
}

func TestInitAgentRecordsItsJoinBeforeItWaitsForAReveal(t *testing.T) {
	w := newSetupWorld(t)
	text := w.token(1)
	w.owner.setReveals(nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.onWait = func(time.Duration) { cancel() }
	err := w.runWith(ctx, true, "", "agent", "--token-file", w.tokenFile(text))
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("the interrupted run = %v, want the context's error", err)
	}
	if !strings.Contains(err.Error(), waitAgain) || strings.Contains(err.Error(), "can't be used again") {
		t.Errorf("the interrupted run says %q, want the line to run it again and not the advice to ask for a new token", err)
	}
	if strings.Contains(w.out.String(), "pairing code") || !w.record().Joined() {
		t.Fatalf("the interrupted run showed %q and left agent.json %+v, want no code shown and the join recorded", w.out.String(), w.record())
	}

	w.onWait = nil
	w.owner.setReveals([]*ownerv1.InviteReveal{w.reveal})
	if err := w.run(false, "", "agent", "--token-file", w.tokenFile(text)); !isWaiting(err) {
		t.Fatalf("the run after the interrupt = %v, want a wait for the owner", err)
	}
	if joins, state, _ := w.owner.snapshot(); len(joins) != 1 || state != ownerv1.InviteState_INVITE_STATE_JOINED {
		t.Errorf("the service saw %d joins and holds the invite as %s, want 1 and JOINED", len(joins), state)
	}
	if code := w.code(text); strings.Count(w.out.String(), code) != 1 {
		t.Errorf("the rerun showed\n%s\nwant the pairing code %q once", w.out.String(), code)
	}
}

func TestInitAgentKeepsARevealThatNoOwnerDeviceSealed(t *testing.T) {
	w := newSetupWorld(t)
	text := w.token(1)
	w.owner.setReveals([]*ownerv1.InviteReveal{{Device: w.reveal.GetDevice(), Reveal: bytes.Repeat([]byte{0x22}, agentdoc.NonceSize)}})
	err := w.run(false, "", "agent", "--token-file", w.tokenFile(text))
	tok, decodeErr := join.DecodeToken(text)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	record := filepath.Join(w.dir, tok.InviteID()+".record")
	if err == nil || !errors.Is(err, join.ErrBadReveal) || !strings.Contains(err.Error(), record) {
		t.Fatalf("init agent = %v, want %v that names the record %s", err, join.ErrBadReveal, record)
	}
	if _, statErr := os.Lstat(record); statErr != nil || strings.Contains(w.out.String(), "pairing code") {
		t.Errorf("the record is %v and the run showed %q, want the record and no code", statErr, w.out.String())
	}
}

func TestInitAgentIsDoneOnlyWhenItsOwnersPolicyHoldsItsKey(t *testing.T) {
	tests := []struct {
		name      string
		withAgent bool
		wantDone  bool
	}{
		{"the invite is approved and the head has no agent of this key", false, false},
		{"the head holds the key", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSetupWorld(t)
			w.owner.afterJoin = ownerv1.InviteState_INVITE_STATE_APPROVED
			text := w.token(1)
			if err := w.run(false, "", "agent", "--token-file", w.tokenFile(text)); !isWaiting(err) {
				t.Fatalf("the first run = %v, want a wait for the owner's policy", err)
			}
			w.owner.publish(t, w.agentKey(), tc.withAgent)
			err := w.run(false, "", "agent")
			if tc.wantDone != (err == nil) || (!tc.wantDone && !isWaiting(err)) {
				t.Fatalf("init agent = %v, want done = %v", err, tc.wantDone)
			}
			wantState, wantName := machine.Started, ""
			if tc.wantDone {
				wantState, wantName = machine.Done, testAgentName
			}
			if got := w.state(); got != wantState {
				t.Errorf("the mode is %q, want %q", got, wantState)
			}
			if got := w.record().Name; got != wantName {
				t.Errorf("agent.json names the agent %q, want %q", got, wantName)
			}
			sock, err := readagent.LoginSocketPath(w.dir)
			if err != nil {
				t.Fatal(err)
			}
			_, configErr := os.Stat(filepath.Join(w.dir, "ssh", "config"))
			held, holdsErr := readagent.Holds(t.Context(), sock)
			if tc.wantDone && (configErr != nil || holdsErr != nil || !sameKey(held, w.agentKey())) {
				t.Errorf("the agent is done, with the config's error %v and the holder's %v, want the config written and the agent key held", configErr, holdsErr)
			}
			if !tc.wantDone && (configErr == nil || holdsErr == nil) {
				t.Errorf("the agent is not done, and it has a config (%v) or a holder (%v)", configErr, holdsErr)
			}
		})
	}

	t.Run("no token and no join is not joined", func(t *testing.T) {
		w := newSetupWorld(t)
		if err := w.run(false, "", "agent"); !isWaiting(err) {
			t.Fatalf("init agent with no token = %v, want a wait", err)
		}
		if got := w.state(); got != machine.NotJoined {
			t.Errorf("the mode is %q, want %q", got, machine.NotJoined)
		}
		if !strings.Contains(w.out.String(), machine.AgentNotJoined) {
			t.Errorf("init agent said\n%s\nwant the line %q", w.out.String(), machine.AgentNotJoined)
		}
		if _, err := os.Lstat(filepath.Join(w.dir, "lock")); err == nil {
			t.Error("a run that had nothing to resume took the agent directory's lock")
		}
	})
}

func TestInitAgentKeepsTheApprovedLoginsThatTheDirectoryHolds(t *testing.T) {
	w := newSetupWorld(t)
	w.owner.afterJoin = ownerv1.InviteState_INVITE_STATE_APPROVED
	w.owner.grants = []policydoc.Grant{{Who: testAgentName, As: "deploy", On: "s1", Approval: "required", Max: 3600}}
	if err := w.run(false, "", "agent", "--token-file", w.tokenFile(w.token(1))); !isWaiting(err) {
		t.Fatalf("the first run = %v, want a wait for the owner's policy", err)
	}
	w.owner.publish(t, w.agentKey(), true)
	if err := w.run(false, "", "agent"); err != nil {
		t.Fatalf("the run that finishes the setup: %v", err)
	}
	cert := &ssh.Certificate{Key: w.agentKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"}, ValidBefore: uint64(time.Now().Add(time.Hour).Unix())} //nolint:gosec // G115: a clock after 1970
	if err := cert.SignCert(rand.Reader, w.owner.admin); err != nil {
		t.Fatal(err)
	}
	path, err := localstate.ApprovedCertFile(w.dir, "deploy", "s1")
	if err != nil {
		t.Fatal(err)
	}
	if err := localstate.WriteFile(path, ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
	m := machine.New(func(k string) string {
		if k == "HOME" || k == "XDG_CONFIG_HOME" {
			return w.base
		}
		return ""
	})
	m.Out = &w.out
	if err := m.Remove(machine.Agent); err != nil {
		t.Fatal(err)
	}
	if err := w.run(false, "", "agent"); err != nil {
		t.Fatalf("the second init agent: %v", err)
	}
	logins, err := os.ReadFile(sshconfig.AgentLoginsPath(w.dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logins), "\nMatch originalhost s1 user deploy\n") {
		t.Errorf("the logins that the second init agent wrote have none of deploy on s1:\n%s", logins)
	}
}

func TestInitAgentRefusesATokenOfAnotherAccount(t *testing.T) {
	w := newSetupWorld(t)
	first := w.token(1)
	if err := w.run(false, "", "agent", "--token-file", w.tokenFile(first)); !isWaiting(err) {
		t.Fatalf("the first run = %v, want a wait", err)
	}
	rec := w.record()
	rec.Tenant = otherTenant
	if err := Save(w.dir, rec); err != nil {
		t.Fatal(err)
	}
	before, _, _ := w.owner.snapshot()
	err := w.run(false, "", "agent", "--token-file", w.tokenFile(w.token(2)))
	if err == nil || isWaiting(err) {
		t.Fatalf("init agent with a token of another account = %v, want a refusal", err)
	}
	if after, _, _ := w.owner.snapshot(); len(after) != len(before) {
		t.Errorf("the service saw %d joins, want the %d of the first run", len(after), len(before))
	}
	if got := w.record(); got.Tenant != otherTenant || got.InviteID != rec.InviteID {
		t.Errorf("the record became %+v, want it unchanged", got)
	}
}

func TestInitAgentRefusesAMachineThatRunsTheCA(t *testing.T) {
	// Only the CA's config marks a machine that runs it, because every enrolled server holds the CA's account, state
	// directory and pair ([calayout.Installed]).
	caConfig := func(t *testing.T, l *calayout.Layout) {
		if err := os.MkdirAll(l.ConfigDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l.ConfigFile(), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name    string
		prep    func(t *testing.T, l *calayout.Layout)
		noToken bool
		want    string
	}{
		{"the CA's config is there", caConfig, false, "runs your routine CA"},
		{"the CA's config is there and no token is given", caConfig, true, "runs your routine CA"},
		{"the check can't run because the config's directory is under a file", func(t *testing.T, l *calayout.Layout) {
			if err := os.WriteFile(l.Passwd+".blocker", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			l.ConfigDir = filepath.Join(l.Passwd+".blocker", "ca")
		}, false, "can't tell whether this machine runs the routine CA"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSetupWorld(t)
			tc.prep(t, &w.ca)
			args := []string{"agent", "--token-file", w.tokenFile(w.token(1))}
			if tc.noToken {
				args = args[:1]
			}
			err := w.run(false, "", args...)
			if err == nil || isWaiting(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("init agent = %v, want a refusal that says %q", err, tc.want)
			}
			if entries, err := os.ReadDir(w.dir); err != nil || len(entries) != 0 {
				t.Errorf("the agent directory holds %d entries (%v), want none", len(entries), err)
			}
			if got := w.state(); got != "" {
				t.Errorf("the mode is %q, want none", got)
			}
			if joins, _, _ := w.owner.snapshot(); len(joins) != 0 {
				t.Errorf("the service saw %d joins, want none", len(joins))
			}
		})
	}
}

func TestInitAgentSaysWhenItCanWriteTheOwnerState(t *testing.T) {
	w := newSetupWorld(t)
	w.owner.afterJoin = ownerv1.InviteState_INVITE_STATE_APPROVED
	if err := w.run(false, "", "agent", "--token-file", w.tokenFile(w.token(1))); !isWaiting(err) {
		t.Fatalf("the first run = %v, want a wait", err)
	}
	w.owner.publish(t, w.agentKey(), true)
	w.out.Reset()
	if err := w.run(false, "", "agent"); err != nil {
		t.Fatalf("the second run: %v", err)
	}
	if !ownerwarn.CanWrite(filepath.Join(w.base, "owner")) {
		t.Fatal("the test's own process can't write the owner directory that it named, so the row proves nothing")
	}
	if !strings.Contains(w.out.String(), ownerwarn.DangerLine) {
		t.Errorf("the setup said\n%s\nwant the line %q", w.out.String(), ownerwarn.DangerLine)
	}
	if got := w.state(); got != machine.Done {
		t.Errorf("the mode is %q, want %q", got, machine.Done)
	}
}

func TestInitAgentWaitsOnATerminalForTenMinutesAtMost(t *testing.T) {
	t.Run("no terminal", func(t *testing.T) {
		w := newSetupWorld(t)
		if err := w.run(false, "", "agent", "--token-file", w.tokenFile(w.token(1))); !isWaiting(err) {
			t.Fatalf("init agent = %v, want a wait", err)
		}
		if len(w.sleeps) != 0 {
			t.Errorf("a run with no terminal waited %v", w.sleeps)
		}
	})
	t.Run("an owner who never approves", func(t *testing.T) {
		w := newSetupWorld(t)
		if err := w.run(true, "", "agent", "--token-file", w.tokenFile(w.token(1))); !isWaiting(err) {
			t.Fatalf("init agent = %v, want a wait", err)
		}
		if got := w.waited(); got > approvalWait || got < approvalWait-policyEvery {
			t.Errorf("the setup waited %v, want about %v and no more", got, approvalWait)
		}
		if got := w.state(); got != machine.Started {
			t.Errorf("the mode is %q, want %q", got, machine.Started)
		}
	})
	t.Run("an owner who approves after a few minutes", func(t *testing.T) {
		w := newSetupWorld(t)
		published := false
		w.onWait = func(total time.Duration) {
			if total >= 3*time.Minute && !published {
				published = true
				w.owner.publish(t, w.agentKey(), true)
				w.owner.setState(ownerv1.InviteState_INVITE_STATE_APPROVED)
			}
		}
		if err := w.run(true, "", "agent", "--token-file", w.tokenFile(w.token(1))); err != nil {
			t.Fatalf("init agent = %v, want done", err)
		}
		if got := w.state(); got != machine.Done {
			t.Errorf("the mode is %q, want %q", got, machine.Done)
		}
	})
}

func TestInitAgentIsReachedByEveryFormOfTheCommand(t *testing.T) {
	tests := []struct {
		name      string
		args      func(w *setupWorld, text string) []string
		stdin     bool
		wantsCode bool
	}{
		{"a token file", func(w *setupWorld, text string) []string { return []string{"agent", "--token-file", w.tokenFile(text)} }, false, true},
		{"a token on stdin", func(*setupWorld, string) []string { return []string{"agent", "--token-file", "-"} }, true, true},
		{"a token file with no mode named", func(w *setupWorld, text string) []string { return []string{"--token-file", w.tokenFile(text)} }, false, true},
		{"a token of no agent with no mode named", func(w *setupWorld, _ string) []string {
			return []string{"--token-file", w.tokenFile(strings.Join([]string{testTenant, w.acct.URL, w.acct.Pin}, " "))}
		}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSetupWorld(t)
			text := w.token(1)
			stdin := ""
			if tc.stdin {
				stdin = text
			}
			err := w.run(false, stdin, tc.args(w, text)...)
			joins, _, reads := w.owner.snapshot()
			if !tc.wantsCode {
				if err == nil || isWaiting(err) || len(joins) != 0 || reads != 0 {
					t.Errorf("init with a token of no agent = %v after %d joins and %d reads, want a refusal with no call", err, len(joins), reads)
				}
				return
			}
			if !isWaiting(err) {
				t.Fatalf("init = %v, want a wait for the owner", err)
			}
			if code := w.code(text); strings.Count(w.out.String(), code) != 1 {
				t.Errorf("the pairing code %s was shown %d times, want 1:\n%s", code, strings.Count(w.out.String(), code), w.out.String())
			}
		})
	}
}

func TestInitWithAV1JoinTokenSaysItIsAnotherVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		args func(file string) []string
	}{
		{"no mode named", func(file string) []string { return []string{"--token-file", file} }},
		{"the agent mode named", func(file string) []string { return []string{"agent", "--token-file", file} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSetupWorld(t)
			words := strings.Fields(w.token(1))
			v1 := strings.Join(append([]string{"tlmaccess-join-v1"}, append(words[1:6:6], words[7:]...)...), " ")
			err := w.run(false, "", tc.args(w.tokenFile(v1))...)
			joins, _, reads := w.owner.snapshot()
			if !errors.Is(err, join.ErrTokenVersion) || len(joins) != 0 || reads != 0 {
				t.Errorf("init with a v1 token = %v after %d joins and %d reads, want %v and no call", err, len(joins), reads, join.ErrTokenVersion)
			}
		})
	}
}
