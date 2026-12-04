package publish

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type signinJoinFake struct {
	*redeemFake
	chain   *deviceChain
	lock    sync.Mutex
	request *commonv1.Signed
	answer  []byte
	reveal  []byte
	reveals int
	proofs  int
}

func (f *signinJoinFake) CreateJoinRequest(ctx context.Context, req *ownerv1.CreateJoinRequestRequest) (*ownerv1.CreateJoinRequestResponse, error) {
	f.lock.Lock()
	f.request = req.GetRequest()
	f.lock.Unlock()
	return f.redeemFake.CreateJoinRequest(ctx, req)
}

func (f *signinJoinFake) GetJoinRequest(context.Context, *ownerv1.GetJoinRequestRequest) (*ownerv1.GetJoinRequestResponse, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	state := ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN
	switch {
	case f.reveal != nil:
		state = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED
	case f.answer != nil:
		state = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED
	}
	email := "ada@example.com"
	identity := &ownerv1.JoinIdentity{MethodId: strings.Repeat("4a", 16), Method: names.MethodApple, Email: &email}
	return &ownerv1.GetJoinRequestResponse{Request: &ownerv1.StoredJoinRequest{Request: f.request, State: state, Answer: f.answer, Reveal: f.reveal, Identity: identity}}, nil
}

func (f *signinJoinFake) RevealJoinRequest(_ context.Context, req *ownerv1.RevealJoinRequestRequest) (*ownerv1.RevealJoinRequestResponse, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.reveals++
	f.reveal = req.GetReveal()
	revealed := ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED
	return &ownerv1.RevealJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, State: &revealed}, nil
}

func (f *signinJoinFake) ProveJoinRequest(context.Context, *ownerv1.ProveJoinRequestRequest) (*ownerv1.ProveJoinRequestResponse, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.proofs++
	return &ownerv1.ProveJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
}

func (f *signinJoinFake) GetPolicy(ctx context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	return f.chain.GetPolicy(ctx, req)
}

func (f *signinJoinFake) PublishPolicy(ctx context.Context, req *ownerv1.PublishPolicyRequest) (*ownerv1.PublishPolicyResponse, error) {
	return f.chain.PublishPolicy(ctx, req)
}

type signinWorld struct {
	*joinRig
	ctx    context.Context
	fake   *signinJoinFake
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newSigninWorld(t *testing.T, lost bool) *signinWorld {
	t.Helper()
	laptop, _ := ed25519Signer(t)
	_, laptopRead := ed25519Signer(t)
	before := policydoc.Doc{
		Tenant: exampleTenant, Version: 6, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: time.Now().Add(24 * time.Hour).Unix(), AdminThreshold: 1,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: lineOf(laptop.PublicKey()), Label: "laptop", Kind: "software"}),
		ReadKeys:  policydoc.NewList(policydoc.ReadKey{Key: laptopRead, Device: "laptop"}),
	}
	signedBefore := signedPolicy(t, before, laptop)
	anchor := before
	anchor.Version, anchor.Previous = 7, policydoc.Hash(signedBefore.Doc)
	signed := signedPolicy(t, anchor, laptop)
	chain := &deviceChain{versions: map[uint64]policydoc.Signed{6: signedBefore, 7: signed}}
	fake := &signinJoinFake{redeemFake: &redeemFake{head: policydoc.Hash(signed.Doc)}, chain: chain}
	fake.serve = fake
	r, ctx := redeemedRig(t, fake.redeemFake)
	w := &signinWorld{joinRig: r, ctx: ctx, fake: fake}
	if lost {
		fake.createErr = connect.NewError(connect.CodeUnavailable, "the answer was lost")
	}
	if err := w.run(); errors.Is(err, machine.ErrSetupWaiting) == lost {
		t.Fatalf("the yes = %v, with its answer lost %t", err, lost)
	}
	rec := w.record(t)
	req, err := agentdoc.DecodeJoinRequest(rec.Request)
	if err != nil {
		t.Fatal(err)
	}
	device := policy.Device{
		Admin: policydoc.AdminKey{Key: req.Key, Label: req.Label, Kind: req.Kind},
		Read:  policydoc.ReadKey{Key: req.ReadKey, Device: req.Label, SealKey: req.SealKey},
	}
	next := device.AddedTo(anchor)
	next.Version, next.Previous = 8, fake.head
	chain.put(8, signedPolicy(t, next, laptop))
	w.in.SigninJoin, w.in.Confirmed = &machine.SigninJoinFlags{Finish: true}, machine.ConfirmedAccount{}
	fake.answer = bytes.Repeat([]byte{7}, agentdoc.NonceSize)
	return w
}

func (w *signinWorld) run() error {
	w.stdout.Reset()
	w.stderr.Reset()
	w.publisher.Admin.Out, w.publisher.Admin.Err = &w.stdout, &w.stderr
	return w.publisher.SigninJoin(w.ctx, w.in)
}

func (w *signinWorld) record(t *testing.T) join.SigninJoinRecord {
	t.Helper()
	rec, found, err := join.ReadSigninJoin(w.paths.Owner)
	if err != nil || !found {
		t.Fatalf("the record: %t, %v", found, err)
	}
	return rec
}

func (w *signinWorld) view(t *testing.T) join.SigninView {
	t.Helper()
	v, err := w.record(t).View()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (w *signinWorld) input(t *testing.T, text string, scan bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	w.in.SigninJoin = &machine.SigninJoinFlags{Finish: true, CodeFile: path}
	if scan {
		w.in.SigninJoin = &machine.SigninJoinFlags{Finish: true, ScanFile: path}
	}
}

func (w *signinWorld) confirmation(t *testing.T) string {
	t.Helper()
	v := w.view(t)
	code, err := agentdoc.ConfirmCode(v.Tenant, v.RequestID, v.Key, v.N, v.E, v.Head)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (w *signinWorld) swapPayload(t *testing.T) string {
	t.Helper()
	v := w.view(t)
	code, err := v.Code()
	if err != nil {
		t.Fatal(err)
	}
	secret := [agentdoc.SwapSecretSize]byte{1, 2, 3}
	payload, err := agentdoc.Payload(agentdoc.FlowDeviceSignin, v.RequestID, "", agentdoc.KindCode, code, &secret)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (w *signinWorld) serveOtherHead(t *testing.T) {
	t.Helper()
	req, err := agentdoc.DecodeJoinRequest(w.record(t).Request)
	if err != nil {
		t.Fatal(err)
	}
	req.Head = "sha256:" + strings.Repeat("c", 64)
	raw, err := canon.Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	w.fake.lock.Lock()
	defer w.fake.lock.Unlock()
	w.fake.request = &commonv1.Signed{Payload: raw, Sig: w.fake.request.GetSig()}
}

func (w *signinWorld) stop() string {
	_, rest, _ := strings.Cut(w.stdout.String(), `"stop":"`)
	stop, _, _ := strings.Cut(rest, `"`)
	return stop
}

func TestTheJoiningDeviceRevealsOnceAndTakesItsBaselineOnlyOnAMatchingConfirmation(t *testing.T) {
	type step struct {
		act  func(t *testing.T, w *signinWorld)
		stop string
	}
	show := step{func(*testing.T, *signinWorld) {}, signinStopShowCode}
	tests := []struct {
		name       string
		lost       bool
		steps      []step
		reveals    int
		proofs     int
		published  bool
		noBaseline bool
	}{
		{"a rerun after the reveal", false, []step{show, show}, 1, 0, false, true},
		{"a lost answer of the request", true, []step{show}, 1, 0, false, false},
		{"a second answer", false, []step{show, {func(_ *testing.T, w *signinWorld) {
			w.fake.answer = bytes.Repeat([]byte{8}, agentdoc.NonceSize)
		}, join.SigninEndSecondAnswer}}, 1, 0, false, false},
		{"a role-swap scan", false, []step{show, {func(t *testing.T, w *signinWorld) { w.input(t, w.swapPayload(t), true) }, signinStopShowCode}}, 1, 1, false, false},
		{"a confirmation that differs, and then the run's end", false, []step{show, {func(t *testing.T, w *signinWorld) { w.input(t, "abcd-efgh\n", false) }, signinStopShowCode},
			{func(_ *testing.T, w *signinWorld) {
				w.in.SigninJoin = &machine.SigninJoinFlags{Finish: true}
				w.publisher.Admin.Now = func() time.Time { return time.Now().Add(join.SigninLife) }
			}, join.SigninEndRunEnded}}, 1, 0, false, true},
		{"a matching confirmation", false, []step{show, {func(t *testing.T, w *signinWorld) { w.input(t, w.confirmation(t)+"\n", false) }, join.SigninEndJoined}}, 1, 0, true, true},
		{"a served request that names another head", false, []step{{func(t *testing.T, w *signinWorld) { w.serveOtherHead(t) }, ""}}, 0, 0, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSigninWorld(t, tc.lost)
			said := ""
			for i, s := range tc.steps {
				s.act(t, w)
				err := w.run()
				said += w.stderr.String()
				if s.stop == "" {
					if err == nil || errors.Is(err, machine.ErrSetupWaiting) || w.stdout.Len() != 0 {
						t.Fatalf("run %d = %v with %s, want a refusal at exit 1 that prints nothing", i+1, err, w.stdout.String())
					}
					continue
				}
				if (s.stop == join.SigninEndJoined) != (err == nil) || (err != nil && !errors.Is(err, machine.ErrSetupWaiting)) || w.stop() != s.stop {
					t.Fatalf("run %d = %v with %s, want the stop %s", i+1, err, w.stdout.String(), s.stop)
				}
				if hasCode := strings.Contains(w.stdout.String(), `"code":"`); hasCode != (s.stop == signinStopShowCode) {
					t.Fatalf("run %d shows a code %t at the stop %s", i+1, hasCode, s.stop)
				}
			}
			s, err := keys.Load(w.paths.Owner)
			switch {
			case err != nil:
				t.Fatal(err)
			case w.fake.reveals != tc.reveals || w.fake.proofs != tc.proofs:
				t.Fatalf("the service read %d reveals and %d proofs, want %d and %d", w.fake.reveals, w.fake.proofs, tc.reveals, tc.proofs)
			case s.Published != tc.published:
				t.Fatalf("the state is published %t, want %t", s.Published, tc.published)
			case tc.published && (s.Head == nil || s.Head.Version != 8):
				t.Fatalf("the baseline is %+v, want version 8", s.Head)
			}
			wantTold := 0
			if tc.noBaseline {
				wantTold = 1
			}
			if told := strings.Count(said, signerKeepsNoBaseline); told != wantTold {
				t.Errorf("the runs said %d times that the key gets no baseline, want it said %t once: %q", told, tc.noBaseline, said)
			}
			if last := tc.steps[len(tc.steps)-1].stop; last == join.SigninEndRunEnded && !strings.Contains(w.stderr.String(), "tilism key revoke desktop") {
				t.Errorf("the run's end says %q, want the way back by tilism key revoke desktop", w.stderr.String())
			}
		})
	}
}

func TestASignerThatReadsTheConfirmationGivesTheCodeAndHoldsAnAnchorUntilTheHeadHoldsTheDevice(t *testing.T) {
	shown := func(w *signinWorld, t *testing.T) string {
		t.Helper()
		code, err := w.view(t).Code()
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	tests := []struct {
		name      string
		signer    func(w *signinWorld, t *testing.T) string
		prepare   func(t *testing.T, w *signinWorld)
		stop      string
		published bool
		anchor    bool
	}{
		{"the signer reads the confirmation", (*signinWorld).confirmation, func(t *testing.T, _ *signinWorld) { signertest.NeedVerifier(t) }, join.SigninEndJoined, true, false},
		{"the owner types the confirmation for the run while the signer reads", shown, func(t *testing.T, w *signinWorld) { w.input(t, w.confirmation(t)+"\n", false) }, join.SigninEndRefused, false, true},
		{"the signer answers a code that differs", shown, nil, join.SigninEndRefused, false, true},
		{"the signer refuses", func(*signinWorld, *testing.T) string { return "" }, nil, join.SigninEndRefused, false, false},
		{"the head does not hold the device yet", (*signinWorld).confirmation, func(_ *testing.T, w *signinWorld) {
			w.fake.chain.mu.Lock()
			defer w.fake.chain.mu.Unlock()
			delete(w.fake.chain.versions, 8)
		}, signinStopWaitingPublish, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSigninWorld(t, false)
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			w.app.followServed = true
			if err := w.run(); !errors.Is(err, machine.ErrSetupWaiting) || w.stop() != signinStopShowCode {
				t.Fatalf("the run that reveals = %v with %s, want the stop %s", err, w.stdout.String(), signinStopShowCode)
			}
			t.Setenv(signertest.ConfirmEnv, tc.signer(w, t))
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			err := w.run()
			if (tc.stop == join.SigninEndJoined) != (err == nil) || (err != nil && !errors.Is(err, machine.ErrSetupWaiting)) || w.stop() != tc.stop {
				t.Fatalf("the confirming run = %v with %s and %q, want the stop %s", err, w.stdout.String(), w.stderr.String(), tc.stop)
			}
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			anchor, err := signertest.Anchor(state)
			switch {
			case err != nil:
				t.Fatal(err)
			case s.Published != tc.published:
				t.Fatalf("the state is published %t, want %t", s.Published, tc.published)
			case (anchor != "") != tc.anchor:
				t.Fatalf("the signer holds the anchor %q, want one held %t", anchor, tc.anchor)
			}
			if tc.stop == join.SigninEndRefused && !strings.Contains(w.stderr.String(), "tilism key revoke desktop") {
				t.Errorf("the end says %q, want the way back by tilism key revoke desktop", w.stderr.String())
			}
		})
	}
}
