package publish

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const deviceJoinHeading = "`tilism init --device-token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P [--signer-cmd CMD --read-signer-cmd CMD2 --pub FILE] --json [--wait-s N] [--scan-stdin | --scan-file PATH]`"

const (
	exampleTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	joinExpires   = 1_700_000_900
)

var errStopped = errors.New("the test stopped the run here")

type deviceAgent struct {
	agentv1connect.UnimplementedAgentServiceHandler
	t        *testing.T
	verifier *sshsig.OpenSSHVerifier
	verified agentdoc.VerifiedInvite
	invite   *commonv1.Signed
	chain    *deviceChain

	mu            sync.Mutex
	served        []byte
	state         ownerv1.InviteState
	getErr        error
	answer        *agentv1.JoinInviteResponse
	reveals       []*ownerv1.InviteReveal
	sent          [][]byte
	stored        []byte
	cancelled     bool
	cancelAtProof bool
	gets          int
	proofs        [][]byte
}

func startDeviceAgent(t *testing.T) (*deviceAgent, keys.Account) {
	t.Helper()
	admin, _ := ed25519Signer(t)
	a := &deviceAgent{t: t, verifier: newVerifier(t), invite: signedDeviceInvite(t, admin, "desktop"), chain: &deviceChain{versions: map[uint64]policydoc.Signed{}}}
	var err error
	if a.verified, err = agentdoc.VerifyDeviceInvite(t.Context(), a.verifier, []ssh.PublicKey{admin.PublicKey()}, exampleTenant, a.invite.GetPayload(), a.invite.GetSig()); err != nil {
		t.Fatal(err)
	}
	server := wire.NewServer()
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), a)
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), a.chain)
	handler, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := coordinatorCert()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(a.chain.guard(handler))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	acct, err := keys.AccountOf(exampleTenant, ts.URL, svc.LeafPin(cert.Certificate[0]).String())
	if err != nil {
		t.Fatal(err)
	}
	return a, acct
}

func signedDeviceInvite(t *testing.T, admin ssh.Signer, label string) *commonv1.Signed {
	t.Helper()
	inviteKey, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	var commits []agentdoc.CommitEntry
	for _, device := range []string{"laptop", "phone"} {
		nonce := bytes.Repeat([]byte{sealedNonce[device]}, agentdoc.NonceSize)
		commit, err := agentdoc.Commitment(agentdoc.FlowDeviceInvite, exampleTenant, joinInviteID, nonce, nil)
		if err != nil {
			t.Fatal(err)
		}
		commits = append(commits, agentdoc.CommitEntry{Commit: commit, Device: device})
	}
	raw, err := canon.Encode(agentdoc.DeviceInvite{
		Commits: canon.NewList(commits...), Expires: joinExpires, InviteID: joinInviteID,
		InviteKey: lineOf(inviteKey.PublicKey()), Label: label, Tenant: exampleTenant, TS: joinExpires - 900,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(admin, agentdoc.NamespaceDeviceInvite, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: raw, Sig: sig}
}

func (a *deviceAgent) GetInvite(context.Context, *agentv1.GetInviteRequest) (*agentv1.GetInviteResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gets++
	if a.getErr != nil {
		return nil, a.getErr
	}
	served := &commonv1.Signed{Payload: a.invite.GetPayload(), Sig: a.invite.GetSig()}
	if a.served != nil {
		served.Payload = a.served
	}
	return &agentv1.GetInviteResponse{State: a.inviteState(), Invite: served, Reveals: a.reveals}, nil
}

func (a *deviceAgent) inviteState() ownerv1.InviteState {
	switch {
	case a.state != ownerv1.InviteState_INVITE_STATE_UNSPECIFIED:
		return a.state
	case a.cancelled:
		return ownerv1.InviteState_INVITE_STATE_CANCELLED
	case a.stored != nil:
		return ownerv1.InviteState_INVITE_STATE_JOINED
	}
	return ownerv1.InviteState_INVITE_STATE_OPEN
}

func (a *deviceAgent) JoinInvite(ctx context.Context, req *agentv1.JoinInviteRequest) (*agentv1.JoinInviteResponse, error) {
	entry := req.GetJoin()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sent = append(a.sent, bytes.Clone(entry.GetObject()))
	if s := a.inviteState(); s != ownerv1.InviteState_INVITE_STATE_OPEN && s != ownerv1.InviteState_INVITE_STATE_JOINED {
		return nil, connect.NewError(connect.CodeUnauthenticated, "the invite key works for JoinInvite only while the invite is open or joined")
	}
	if a.answer != nil {
		return a.answer, nil
	}
	if _, err := agentdoc.VerifyDeviceJoin(ctx, a.verifier, a.verified, entry.GetObject(), entry.GetSigs()); err != nil {
		a.t.Errorf("the service refused the join that the device sent: %v", err)
		return refusedJoin(ownerv1.Refusal_REFUSAL_INVALID), nil
	}
	joined := ownerv1.InviteState_INVITE_STATE_JOINED
	switch {
	case a.stored == nil:
		a.stored = bytes.Clone(entry.GetObject())
		return &agentv1.JoinInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, State: &joined}, nil
	case bytes.Equal(a.stored, entry.GetObject()):
		return &agentv1.JoinInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, State: &joined}, nil
	}
	a.cancelled = true
	return refusedJoin(ownerv1.Refusal_REFUSAL_STALE), nil
}

func (a *deviceAgent) ProveInvite(_ context.Context, req *agentv1.ProveInviteRequest) (*agentv1.ProveInviteResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelled = a.cancelled || a.cancelAtProof
	if s := a.inviteState(); s != ownerv1.InviteState_INVITE_STATE_OPEN && s != ownerv1.InviteState_INVITE_STATE_JOINED {
		return nil, connect.NewError(connect.CodeUnauthenticated, "the invite key works for ProveInvite only while the invite is open or joined")
	}
	a.proofs = append(a.proofs, bytes.Clone(req.GetProof()))
	switch {
	case len(a.proofs) == 1:
		return &agentv1.ProveInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
	case bytes.Equal(a.proofs[0], req.GetProof()):
		return &agentv1.ProveInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}, nil
	}
	stale := ownerv1.Refusal_REFUSAL_STALE
	return &agentv1.ProveInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &stale}, nil
}

func refusedJoin(r ownerv1.Refusal) *agentv1.JoinInviteResponse {
	return &agentv1.JoinInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &r}
}

func (a *deviceAgent) script(change func(a *deviceAgent)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

func (a *deviceAgent) snapshot() (sent [][]byte, stored []byte, gets int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.sent), a.stored, a.gets
}

type joinWorld struct {
	*joinRig
	agent  *deviceAgent
	acct   keys.Account
	now    time.Time
	paused time.Duration
	out    bytes.Buffer
	asked  int
	ctx    context.Context
}

func newJoinWorld(t *testing.T, inCall bool) *joinWorld {
	t.Helper()
	w := &joinWorld{joinRig: newJoinRig(t, inCall), now: time.Unix(joinExpires-600, 0)}
	w.agent, w.acct = startDeviceAgent(t)
	w.writeToken(t, joinAnchorHash)
	w.in.Confirmed = machine.ConfirmedAccount{Tenant: w.acct.Tenant, URL: w.acct.URL, Pin: w.acct.Pin}
	w.publisher.Admin.Out = &w.out
	w.publisher.Admin.Now = func() time.Time { return w.now }
	if !inCall {
		w.admin.set(t, signertest.StorageEnv, "se")
		w.publisher.Verifier = newVerifier(t)
	}
	return w
}

func (w *joinWorld) writeToken(t *testing.T, hash string) {
	t.Helper()
	sum := sha256.Sum256(w.agent.invite.GetPayload())
	text := strings.Join([]string{"tlmaccess-device-v1", "desktop", w.acct.Tenant, w.acct.URL, w.acct.Pin, joinInviteID,
		hex.EncodeToString(sum[:]), strings.Repeat("01", 32), "7", hash}, " ")
	w.writeFile(t, text)
	if !w.inCall {
		w.admin.set(t, signertest.TokenEnv, text)
	}
}

func (w *joinWorld) run(t *testing.T, stop func(step string) error) error {
	t.Helper()
	ctx := t.Context()
	if w.ctx != nil {
		ctx = w.ctx
	}
	if w.inCall {
		ctx = signer.WithCallbacks(ctx, w.app.sign, signertest.Check)
	}
	w.out.Reset()
	w.paused = 0
	pause := func(_ context.Context, d time.Duration) error {
		w.now, w.paused = w.now.Add(d), w.paused+d
		return nil
	}
	return w.publisher.joinDevice(ctx, w.in, joinTest{wrote: stop, pause: pause})
}

func stopAt(name string) func(step string) error {
	return func(step string) error {
		if step == name {
			return errStopped
		}
		return nil
	}
}

func (w *joinWorld) record(t *testing.T) (join.DeviceJoinRecord, bool) {
	t.Helper()
	rec, found, err := join.ReadDeviceJoin(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return rec, found
}

func (w *joinWorld) doc(t *testing.T) deviceJoinDoc {
	t.Helper()
	var doc deviceJoinDoc
	if err := json.Unmarshal(w.out.Bytes(), &doc); err != nil {
		t.Fatalf("the run printed %q, which is no document: %v", w.out.String(), err)
	}
	return doc
}

func (w *joinWorld) adminSigns(t *testing.T) int {
	t.Helper()
	n := 0
	for _, call := range w.signerCalls(t) {
		if call == "sign" || call == "admin sign" {
			n++
		}
	}
	return n
}

func TestInitDeviceTokenFileMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, deviceJoinHeading)
	if len(examples) != 10 {
		t.Fatalf("the section of cmd/tilism/JSON.md holds %d json examples, want 10, the last of them the document of a stop", len(examples))
	}
	tests := []struct {
		name    string
		reveals []*ownerv1.InviteReveal
		rerunAt ownerv1.InviteState
		walk    func(t *testing.T, w *walkWorld)
		example int
		noLine  bool
		joined  bool
	}{
		{name: "an approved invite whose head holds the keys", walk: func(t *testing.T, w *walkWorld) {
			w.put(t, w.withDevice(w.device()))
		}, example: 4, noLine: true, joined: true},
		{name: "a signer that holds another version 8 and refuses the chain's as a fork", walk: func(t *testing.T, w *walkWorld) {
			head := w.withDevice(w.device())
			w.put(t, head)
			head.Expires++
			w.holdBaseline(t, head)
		}, example: 8, noLine: true},
		{name: "an approved invite whose head holds another seal key", walk: func(t *testing.T, w *walkWorld) {
			d := w.device()
			d.Read.SealKey = sealKeyNamed(t, "desktop")
			w.put(t, w.withDevice(d))
		}, example: 2},
		{name: "an approved invite whose chain can't be checked", walk: func(t *testing.T, w *walkWorld) {
			w.put(t, w.withDevice(w.device()))
			w.publisher.Verifier = noVerdict{Verifier: newVerifier(t), namespace: policydoc.Namespace}
		}, example: 3},
		{name: "an approved invite whose wait ended with no head that holds the keys", walk: func(_ *testing.T, w *walkWorld) {
			w.now = time.Unix(joinExpires, 0).Add(waitGrace)
		}, example: 7},
		{name: "a join that stood and no reveal", example: 0},
		{name: "laptop's reveal", reveals: []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])}, example: 1},
		{name: "a join that stood, at a cancelled invite", reveals: []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])},
			rerunAt: ownerv1.InviteState_INVITE_STATE_CANCELLED, example: 5, noLine: true},
		{name: "a reveal that misses its commitment", reveals: []*ownerv1.InviteReveal{revealOf("laptop", 0x33)}, example: 6},
		{name: "a join that stood, at an expired invite", reveals: []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])},
			rerunAt: ownerv1.InviteState_INVITE_STATE_EXPIRED, example: 7},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var w *joinWorld
			if tc.walk != nil {
				ww := newWalkWorld(t, exampleTenant)
				tc.walk(t, ww)
				w = ww.joinWorld
			} else {
				w = newJoinWorld(t, false)
				w.agent.script(func(a *deviceAgent) { a.reveals = tc.reveals })
			}
			var stderr bytes.Buffer
			w.publisher.Admin.Err = &stderr
			var wantErr error
			if !tc.joined {
				wantErr = machine.ErrSetupWaiting
			}
			if err := w.run(t, nil); !errors.Is(err, wantErr) {
				t.Fatalf("the join = %v, want %v", err, wantErr)
			}
			if tc.rerunAt != ownerv1.InviteState_INVITE_STATE_UNSPECIFIED {
				w.agent.script(func(a *deviceAgent) { a.state = tc.rerunAt })
				if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
					t.Fatalf("the rerun at %s = %v, want it to wait at exit 3", tc.rerunAt, err)
				}
			}
			want := strings.NewReplacer(joinURL, w.acct.URL, joinPin, w.acct.Pin).Replace(examples[tc.example])
			if w.out.String() != want {
				t.Errorf("the join printed\n%s\nand example %d of cmd/tilism/JSON.md is\n%s", w.out.String(), tc.example+1, want)
			}
			if tc.noLine && strings.Contains(stderr.String(), "tilism: ") {
				t.Errorf("stderr holds %q, want no `tilism:` line beside this end", stderr.String())
			}
		})
	}
}

func TestADoneJoinPrintsItsDocumentAndRunsNoSigner(t *testing.T) {
	examples := jsondoctest.Examples(t, deviceJoinHeading)
	if len(examples) < 5 {
		t.Fatalf("the init --device-token-file section holds %d json examples, want the done join as the 5th", len(examples))
	}
	r := newJoinRig(t, false)
	text := strings.Join([]string{"tlmaccess-device-v1", "desktop", exampleTenant, joinURL, joinPin, joinInviteID,
		strings.Repeat("b4", 32), strings.Repeat("01", 32), "7", joinAnchorHash}, " ")
	r.writeFile(t, text)
	r.in.Confirmed.Tenant = exampleTenant
	r.admin.set(t, signertest.FaultEnv, signertest.FaultFail)
	var out bytes.Buffer
	r.publisher.Admin.Out = &out
	s := keys.State{Keys: []keys.Key{{Label: "desktop", Pub: lineOf(signertest.PublicKey()), Storage: "se", Kind: "se"}},
		Tenant: exampleTenant, CoordinatorURL: joinURL, CoordinatorPin: joinPin}
	if err := keys.Save(r.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	rec := join.DeviceJoinRecord{Tenant: exampleTenant, URL: joinURL, Pin: joinPin, InviteID: joinInviteID, Label: "desktop",
		Expires: joinExpires, AnchorVersion: 7, AnchorHash: joinAnchorHash, SignerFollows: true, Stood: true, Approver: "laptop",
		End: endJoined, DoneVersion: 8, DoneHash: "sha256:" + strings.Repeat("d", 64)}
	if err := join.WriteDeviceJoin(r.paths.Owner, rec); err != nil {
		t.Fatal(err)
	}
	if err := machine.SetState(r.paths.Mode, machine.Owner, machine.Done); err != nil {
		t.Fatal(err)
	}
	if err := r.publisher.JoinDevice(t.Context(), r.in); err != nil {
		t.Fatalf("the rerun of a done join = %v, want exit 0", err)
	}
	if out.String() != examples[4] {
		t.Errorf("the rerun printed\n%s\nand the example of a done join is\n%s", out.String(), examples[4])
	}
	if admin, read := r.signerCalls(t), r.readCalls(t); len(admin)+len(read) != 0 {
		t.Errorf("the helpers were asked %v and %v, want nothing", admin, read)
	}
}

func TestTheJoinRefusesAServedInviteOfAnotherHash(t *testing.T) {
	w := newJoinWorld(t, false)
	admin, _ := ed25519Signer(t)
	another := signedDeviceInvite(t, admin, "another").GetPayload()
	w.agent.script(func(a *deviceAgent) { a.served = another })
	if err := w.run(t, nil); !errors.Is(err, join.ErrServedDeviceInvite) {
		t.Fatalf("the join = %v, want join.ErrServedDeviceInvite", err)
	}
	if _, found := w.record(t); found || w.out.Len() != 0 {
		t.Errorf("the run printed %q and left a record (%t), want neither", w.out.String(), found)
	}
	if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != "" {
		t.Errorf("the owner mode is %q, want no mark", stored[machine.Owner])
	}
	if sent, _, _ := w.agent.snapshot(); len(sent) != 0 {
		t.Errorf("the service took %d joins, want none", len(sent))
	}
}

func TestAnInviteCancelledBeforeTheJoinEndsWithJoinSentFalse(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(w *joinWorld)
		end     string
	}{
		{"a cancelled invite", func(w *joinWorld) {
			w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_CANCELLED })
		}, endCancelled},
		{"an invite key that the service refuses", func(w *joinWorld) {
			w.agent.script(func(a *deviceAgent) {
				a.getErr = connect.NewError(connect.CodeUnauthenticated, "the invite key is refused")
			})
		}, endExpired},
		{"a clock past expires and 30 seconds", func(w *joinWorld) { w.now = time.Unix(joinExpires, 0).Add(waitGrace) }, endExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			tc.prepare(w)
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the join = %v, want its end at exit 3", err)
			}
			if doc := w.doc(t); doc.JoinSent || doc.End == nil || *doc.End != tc.end || len(doc.WaitingFor) != 0 {
				t.Errorf("the document is %s, want the end %s with join_sent false", w.out.String(), tc.end)
			}
			if _, found := w.record(t); found {
				t.Error("the run left a join record, want nothing written")
			}
			if sent, _, _ := w.agent.snapshot(); len(sent) != 0 {
				t.Errorf("the service took %d joins, want none", len(sent))
			}
		})
	}
}

func TestARerunAfterAStopAtEachWriteSendsTheFirstBytes(t *testing.T) {
	for _, step := range []string{"mark", "keys", "account", "invite", "join", "invite_sig", "admin_sig", "send", "stood"} {
		t.Run(step, func(t *testing.T) {
			w := newJoinWorld(t, false)
			if err := w.run(t, stopAt(step)); !errors.Is(err, errStopped) {
				t.Fatalf("the run stopped after %s = %v, want the stop", step, err)
			}
			first, _ := w.record(t)
			w.now = w.now.Add(time.Minute)
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the rerun = %v, want it to wait at exit 3", err)
			}
			if doc := w.doc(t); !doc.JoinSent || !slices.Equal(doc.WaitingFor, []string{waitReveal}) {
				t.Errorf("the rerun printed %s, want a join that stood and waits for a reveal", w.out.String())
			}
			sent, stored, _ := w.agent.snapshot()
			rec, _ := w.record(t)
			if !rec.Stood || !bytes.Equal(rec.Join, stored) || (first.Join != nil && !bytes.Equal(first.Join, stored)) {
				t.Errorf("the record stood %t, and the service holds other bytes than the record or the first run's", rec.Stood)
			}
			for i, got := range sent {
				if !bytes.Equal(got, stored) {
					t.Errorf("send %d held other bytes than the join that stood", i+1)
				}
			}
			if s, err := keys.Load(w.paths.Owner); err != nil || s.NewAccount || s.Tenant != w.acct.Tenant {
				t.Errorf("the owner state is %+v, %v, want the token's account and no new account", s, err)
			}
		})
	}
}

func TestARerunAfterTheJoinStoodSignsNothing(t *testing.T) {
	w := newJoinWorld(t, false)
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the join = %v, want it to wait at exit 3", err)
	}
	signed := w.adminSigns(t)
	w.admin.set(t, signertest.FaultEnv, signertest.FaultFail)
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want it to wait at exit 3 with no signature", err)
	}
	if got := w.adminSigns(t); got != signed {
		t.Errorf("the admin key was asked to sign %d times, want the first run's %d", got, signed)
	}
	if sent, stored, _ := w.agent.snapshot(); len(sent) != 2 || !bytes.Equal(sent[1], stored) {
		t.Errorf("the service took %d joins, want the stored join sent again", len(sent))
	}
}

func (w *joinWorld) holdsRefusedEnd(t *testing.T, err error, stderr *bytes.Buffer, line string) {
	t.Helper()
	if !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the end at exit 3", err)
	}
	if doc := w.doc(t); doc.End == nil || *doc.End != endRefused || doc.Stop != nil {
		t.Errorf("the run printed %s, want the end %s and no stop", w.out.String(), endRefused)
	}
	if rec, _ := w.record(t); rec.End != endRefused {
		t.Errorf("the record's end = %q, want %q", rec.End, endRefused)
	}
	if !strings.Contains(stderr.String(), line) || !strings.Contains(stderr.String(), joinCancelThenRerun) {
		t.Errorf("stderr holds %q, want the refusal %q with the line that asks for a cancel and a rerun", stderr.String(), line)
	}
}

func TestAJoinRefusedByTheServiceIsNoStoodJoin(t *testing.T) {
	w := newJoinWorld(t, false)
	var stderr bytes.Buffer
	w.publisher.Admin.Err = &stderr
	w.agent.script(func(a *deviceAgent) { a.answer = refusedJoin(ownerv1.Refusal_REFUSAL_SCOPE) })
	w.holdsRefusedEnd(t, w.run(t, nil), &stderr, "REFUSAL_SCOPE")
	if rec, _ := w.record(t); rec.Stood {
		t.Error("the record holds the mark that the join stood, want none")
	}
	w.agent.script(func(a *deviceAgent) { a.cancelled = true })
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun after the cancel = %v, want its end at exit 3", err)
	}
	if rec, _ := w.record(t); rec.End != endCancelled {
		t.Errorf("the record's end = %q, want %q", rec.End, endCancelled)
	}
}

func TestAJoinRefusedForItsWindowReadsTheInviteAndSignsNoOther(t *testing.T) {
	for _, state := range []ownerv1.InviteState{ownerv1.InviteState_INVITE_STATE_OPEN, ownerv1.InviteState_INVITE_STATE_JOINED} {
		t.Run(state.String(), func(t *testing.T) {
			w := newJoinWorld(t, false)
			if err := w.run(t, stopAt("admin_sig")); !errors.Is(err, errStopped) {
				t.Fatalf("the run stopped after its signatures = %v, want the stop", err)
			}
			first, _ := w.record(t)
			signed := w.adminSigns(t)
			_, _, gets := w.agent.snapshot()
			w.agent.script(func(a *deviceAgent) {
				a.answer = refusedJoin(ownerv1.Refusal_REFUSAL_WINDOW)
				a.state = state
			})
			w.now = w.now.Add(6 * time.Minute)
			var stderr bytes.Buffer
			w.publisher.Admin.Err = &stderr
			w.holdsRefusedEnd(t, w.run(t, nil), &stderr, errJoinNotHeld.Error())
			if _, _, after := w.agent.snapshot(); after != gets+1 {
				t.Errorf("the rerun read the invite %d times, want once, after the refusal", after-gets)
			}
			if rec, _ := w.record(t); rec.Stood || !bytes.Equal(rec.Join, first.Join) || w.adminSigns(t) != signed {
				t.Errorf("the rerun recorded stood %t, other bytes or a signature, want nothing new", rec.Stood)
			}
			w.agent.script(func(a *deviceAgent) { a.state, a.cancelled = ownerv1.InviteState_INVITE_STATE_UNSPECIFIED, true })
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the rerun after the cancel = %v, want its end at exit 3", err)
			}
			if rec, _ := w.record(t); rec.End != endCancelled {
				t.Errorf("the record's end = %q, want %q", rec.End, endCancelled)
			}
		})
	}
}

func TestStep4EndsAnInviteByItsStateAndItsWaitBeforeAJoinIsSent(t *testing.T) {
	t.Parallel()
	waitEnd := inviteWaitEnd(joinExpires)
	tests := []struct {
		name    string
		state   ownerv1.InviteState
		now     time.Time
		want    string
		wantErr error
	}{
		{"a cancelled invite", ownerv1.InviteState_INVITE_STATE_CANCELLED, waitEnd.Add(-time.Hour), endCancelled, nil},
		{"an expired invite", ownerv1.InviteState_INVITE_STATE_EXPIRED, waitEnd.Add(-time.Hour), endExpired, nil},
		{"an approved invite", ownerv1.InviteState_INVITE_STATE_APPROVED, waitEnd.Add(-time.Hour), "", errInviteTaken},
		{"an approved invite whose wait has ended", ownerv1.InviteState_INVITE_STATE_APPROVED, waitEnd.Add(time.Hour), "", errInviteTaken},
		{"an open invite 1 second before its wait ends", ownerv1.InviteState_INVITE_STATE_OPEN, waitEnd.Add(-time.Second), "", nil},
		{"a joined invite 1 second before its wait ends", ownerv1.InviteState_INVITE_STATE_JOINED, waitEnd.Add(-time.Second), "", nil},
		{"an open invite when its wait ends", ownerv1.InviteState_INVITE_STATE_OPEN, waitEnd, endExpired, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := deviceJoinRun{p: Publisher{Admin: keys.Admin{Now: func() time.Time { return tc.now }}}}
			end, err := r.inviteEnd(tc.state, joinExpires)
			if end != tc.want || !errors.Is(err, tc.wantErr) || (tc.wantErr != nil && !strings.Contains(err.Error(), "Make a new device invite")) {
				t.Errorf("inviteEnd = %q, %v, want %q and the error %v, which says to make a new device invite", end, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestAnInviteApprovedBeforeTheJoinIsSentWritesNothing(t *testing.T) {
	w := newJoinWorld(t, false)
	w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
	if err := w.run(t, nil); !errors.Is(err, errInviteTaken) {
		t.Fatalf("the run = %v, want %v", err, errInviteTaken)
	}
	if _, found := w.record(t); found {
		t.Error("a join record exists after step 4 read an approved invite, want none")
	}
}

func TestAJoinAtAnInviteApprovedForAnotherEndsOnceTheInviteHasExpired(t *testing.T) {
	w := newJoinWorld(t, false)
	if err := w.run(t, stopAt("admin_sig")); !errors.Is(err, errStopped) {
		t.Fatalf("the run stopped after its signatures = %v, want the stop", err)
	}
	w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
	if err := w.run(t, nil); err == nil || !errors.Is(err, errInviteApproved) || !strings.Contains(err.Error(), joinRerunAfterExpires) {
		t.Fatalf("the rerun = %v, want %v with the line that asks for a rerun once the invite has expired", err, errInviteApproved)
	}
	w.now = inviteWaitEnd(joinExpires)
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun after the invite expired = %v, want its end at exit 3", err)
	}
	if rec, _ := w.record(t); rec.End != endExpired {
		t.Errorf("the record's end = %q, want %q", rec.End, endExpired)
	}
}

func TestAnInviteCancelledAfterASendEndsWithJoinSentTrue(t *testing.T) {
	w := newJoinWorld(t, false)
	if err := w.run(t, stopAt("send")); !errors.Is(err, errStopped) {
		t.Fatalf("the run stopped after its send = %v, want the stop", err)
	}
	w.agent.script(func(a *deviceAgent) { a.cancelled = true })
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want its end at exit 3", err)
	}
	if doc := w.doc(t); !doc.JoinSent || doc.End == nil || *doc.End != endCancelled {
		t.Errorf("the rerun printed %s, want the end %s with join_sent true", w.out.String(), endCancelled)
	}
}

func TestAJoinAnsweredStaleEndsWithJoinSentFalse(t *testing.T) {
	tests := []struct {
		name    string
		readErr error
	}{
		{name: "a read that answers"},
		{name: "a read that fails, and its rerun", readErr: connect.NewError(connect.CodeUnavailable, "the service is unavailable")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			w.agent.script(func(a *deviceAgent) { a.stored = []byte("the join of the token's other holder") })
			failRead := func(step string) error {
				if step == "admin_sig" && tc.readErr != nil {
					w.agent.script(func(a *deviceAgent) { a.getErr = tc.readErr })
				}
				return nil
			}
			err := w.run(t, failRead)
			if tc.readErr != nil {
				if err == nil || !strings.Contains(err.Error(), "the invite's state could not be read") {
					t.Fatalf("the join = %v, want the failed read's error", err)
				}
				w.agent.script(func(a *deviceAgent) { a.getErr = nil })
				err = w.run(t, nil)
			}
			if !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the last run = %v, want its end at exit 3", err)
			}
			if doc := w.doc(t); doc.JoinSent || doc.End == nil || *doc.End != endCancelled {
				t.Errorf("the last run printed %s, want the end %s with join_sent false", w.out.String(), endCancelled)
			}
		})
	}
}

func TestAHelperWithNoSealKeySendsAJoinWithoutOne(t *testing.T) {
	seal := sealKeyNamed(t, "desktop")
	tests := []struct {
		name   string
		inCall bool
		made   bool
		seal   string
	}{
		{name: "the Mac, a seal key", seal: seal},
		{name: "the Mac, unknown command"},
		{name: "a call, a seal key", inCall: true, seal: seal},
		{name: "a call, unknown command", inCall: true},
		{name: "a key file that this CLI made", made: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, tc.inCall)
			switch {
			case tc.made:
				copyBackupFile(t, filepath.Join(w.paths.Owner, "keys", "desktop"))
				w.atTerminal(t, "y\n3\n")
				w.in.Owner = machine.OwnerKey{}
			case tc.seal == "":
			case tc.inCall:
				answer := scriptedLine(tc.seal)
				w.app.sealPub = &answer
			default:
				w.admin.set(t, signertest.SealPubEnv, tc.seal)
			}
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the join = %v, want it to wait at exit 3", err)
			}
			if tc.made {
				s, err := keys.Load(w.paths.Owner)
				if err != nil || s.SealKey == "" {
					t.Fatalf("the owner state holds the seal key %q (%v), want the one that the key step made", s.SealKey, err)
				}
				tc.seal = s.SealKey
			}
			_, stored, _ := w.agent.snapshot()
			doc, err := agentdoc.DecodeDeviceJoin(stored)
			if err != nil || doc.SealKey != tc.seal {
				t.Errorf("the join that stood holds the seal key %q (%v), want %q", doc.SealKey, err, tc.seal)
			}
		})
	}
}
