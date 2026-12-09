package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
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
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type signinJoinFake struct {
	*redeemFake
	chain         *deviceChain
	lock          sync.Mutex
	request       *commonv1.Signed
	answer        []byte
	reveal        []byte
	reveals       int
	proofs        int
	readRefused   bool
	readsOnceHeld bool
	missing       bool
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
	if f.missing {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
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
	f.lock.Lock()
	refused, gated := f.readRefused, f.readsOnceHeld
	f.lock.Unlock()
	if refused {
		return nil, connect.NewError(connect.CodeUnauthenticated, "the read token is refused")
	}
	f.chain.mu.Lock()
	_, held := f.chain.versions[8]
	f.chain.mu.Unlock()
	if gated && !held {
		return nil, connect.NewError(connect.CodeUnauthenticated, "no head holds this read key")
	}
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

func newSigninWorld(t *testing.T, lost bool, shape ...func(*policydoc.Doc)) *signinWorld {
	t.Helper()
	laptop, _ := ed25519Signer(t)
	_, laptopRead := p384Signer(t)
	before := policydoc.Doc{
		Tenant: exampleTenant, Version: 6, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: time.Now().Add(2 * join.ConfirmWindow).Unix(), AdminThreshold: 1,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: lineOf(laptop.PublicKey()), Label: "laptop", Kind: "software"}),
		ReadKeys:  policydoc.NewList(policydoc.ReadKey{Key: laptopRead, Device: "laptop"}),
	}
	signedBefore := signedPolicy(t, before, laptop)
	anchor := before
	anchor.Version, anchor.Previous = 7, policydoc.Hash(signedBefore.Doc)
	for _, edit := range shape {
		edit(&anchor)
	}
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

func (w *signinWorld) unpublish() {
	w.fake.lock.Lock()
	w.fake.readsOnceHeld = true
	w.fake.lock.Unlock()
	w.fake.chain.mu.Lock()
	defer w.fake.chain.mu.Unlock()
	delete(w.fake.chain.versions, 8)
}

func (w *signinWorld) asKeyFile(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "desktop")
	copyKeyFile(t, path, sharedMacKey)
	s, err := keys.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "desktop" })
	s.Keys[i].Signer, s.ReadKeyStaged = signer.Config{Kind: signer.KindFile, Path: path}, true
	if err := keys.Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	w.ctx, w.publisher.Verifier = t.Context(), newVerifier(t)
}

func (w *signinWorld) stop() string {
	_, rest, _ := strings.Cut(w.stdout.String(), `"stop":"`)
	stop, _, _ := strings.Cut(rest, `"`)
	return stop
}

var runDocKeys = []string{"code", "input_result", "label", "payload", "payload_reason", "retry", "stop", "v"}

func documentKeys(t *testing.T, out string) []string {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout %q is no JSON document: %v", out, err)
	}
	return slices.Sorted(maps.Keys(doc))
}

func coordinatorConfirm(t *testing.T, f *signinJoinFake) string {
	t.Helper()
	f.lock.Lock()
	defer f.lock.Unlock()
	req, err := agentdoc.DecodeJoinRequest(f.request.GetPayload())
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.Key))
	if err != nil {
		t.Fatal(err)
	}
	code, err := agentdoc.ConfirmCode(req.Tenant, req.RequestID, key, f.reveal, f.answer, req.Head)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestTheJoiningDeviceRevealsOnceAndEndsRefusedWhenItsSignerReadsNoConfirmation(t *testing.T) {
	type step struct {
		act  func(t *testing.T, w *signinWorld)
		stop string
	}
	show := step{func(*testing.T, *signinWorld) {}, signinStopShowCode}
	refused := func(act func(t *testing.T, w *signinWorld)) step { return step{act, join.SigninEndRefused} }
	tests := []struct {
		name      string
		lost      bool
		steps     []step
		reveals   int
		proofs    int
		readsNone bool
	}{
		{"a rerun after the reveal", false, []step{show, refused(func(*testing.T, *signinWorld) {})}, 1, 0, true},
		{"a lost answer of the request", true, []step{show}, 1, 0, false},
		{"a second answer", false, []step{show, {func(_ *testing.T, w *signinWorld) {
			w.fake.answer = bytes.Repeat([]byte{8}, agentdoc.NonceSize)
		}, join.SigninEndSecondAnswer}}, 1, 0, false},
		{"a role-swap scan", false, []step{show, {func(t *testing.T, w *signinWorld) { w.input(t, w.swapPayload(t), true) }, signinStopShowCode}}, 1, 1, false},
		{"a confirmation that differs", false, []step{show, refused(func(t *testing.T, w *signinWorld) { w.input(t, "abcd-efgh\n", false) })}, 1, 0, true},
		{"the confirmation that the coordinator computes, typed by the owner", false, []step{show, refused(func(t *testing.T, w *signinWorld) {
			w.input(t, coordinatorConfirm(t, w.fake)+"\n", false)
		})}, 1, 0, true},
		{"a key file's matching confirmation", false, []step{show, refused(func(t *testing.T, w *signinWorld) {
			w.asKeyFile(t)
			w.input(t, w.confirmation(t)+"\n", false)
		})}, 1, 0, true},
		{"a key file's run past its 600 seconds", false, []step{show, {func(t *testing.T, w *signinWorld) {
			w.asKeyFile(t)
			w.publisher.Admin.Now = func() time.Time { return time.Now().Add(join.SigninLife) }
		}, join.SigninEndRunEnded}}, 1, 0, false},
		{"a served request that names another head", false, []step{{func(t *testing.T, w *signinWorld) { w.serveOtherHead(t) }, ""}}, 0, 0, false},
		{"no record", false, []step{{func(t *testing.T, w *signinWorld) {
			if err := os.Remove(filepath.Join(w.paths.Owner, localstate.SigninJoinFile)); err != nil {
				t.Fatal(err)
			}
		}, signinStopExpired}}, 0, 0, false},
		{"a request that the service does not hold", false, []step{{func(_ *testing.T, w *signinWorld) { w.fake.missing = true }, signinStopExpired}}, 0, 0, false},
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
				if got := documentKeys(t, w.stdout.String()); !slices.Equal(got, runDocKeys) {
					t.Fatalf("run %d printed the keys %v, want the run document's %v", i+1, got, runDocKeys)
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
			case s.Published || s.Head != nil:
				t.Fatalf("the state is published %t with the baseline %+v, want no baseline", s.Published, s.Head)
			}
			if told := strings.Contains(said, errSignerReadsNoConfirm.Error()); told != tc.readsNone {
				t.Errorf("the runs said that the signer reads no confirmation %t, want %t: %q", told, tc.readsNone, said)
			}
			if last := tc.steps[len(tc.steps)-1].stop; (last == join.SigninEndRunEnded || last == join.SigninEndRefused) && !strings.Contains(w.stderr.String(), "tilism key revoke desktop") {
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
	needVerifier := func(t *testing.T, _ *signinWorld) { signertest.NeedVerifier(t) }
	tests := []struct {
		name      string
		signer    func(w *signinWorld, t *testing.T) string
		prepare   func(t *testing.T, w *signinWorld)
		late      time.Duration
		stop      string
		published bool
		anchor    bool
		refusal   error
		shape     func(*policydoc.Doc)
	}{
		{"the signer is shown a committed head of another tenant", (*signinWorld).confirmation, needVerifier, 0, join.SigninEndRefused, false, false, nil,
			func(d *policydoc.Doc) { d.Tenant = otherTenant }},
		{"the signer reads the confirmation", (*signinWorld).confirmation, needVerifier, 0, join.SigninEndJoined, true, false, nil, nil},
		{"the signer reads the confirmation past the run's 600 seconds, inside its window", (*signinWorld).confirmation, needVerifier, join.ConfirmWindow - time.Second, join.SigninEndJoined, true, false, nil, nil},
		{"the signer is asked at the end of the confirmation's window", (*signinWorld).confirmation, nil, join.ConfirmWindow, join.SigninEndRunEnded, false, false, nil, nil},
		{"the owner types the confirmation for the run while the signer reads", shown, func(t *testing.T, w *signinWorld) { w.input(t, w.confirmation(t)+"\n", false) }, 0, join.SigninEndRefused, false, true, nil, nil},
		{"the signer answers a code that differs", shown, nil, 0, join.SigninEndRefused, false, true, nil, nil},
		{"the signer refuses", func(*signinWorld, *testing.T) string { return "" }, nil, 0, join.SigninEndRefused, false, false, nil, nil},
		{"the head does not hold the device yet", (*signinWorld).confirmation, func(_ *testing.T, w *signinWorld) {
			w.fake.chain.mu.Lock()
			defer w.fake.chain.mu.Unlock()
			delete(w.fake.chain.versions, 8)
		}, 0, signinStopWaitingPublish, false, true, nil, nil},
		{"the service refuses the head's read before the publish lands", (*signinWorld).confirmation, func(_ *testing.T, w *signinWorld) { w.unpublish() }, 0, signinStopShowCode, false, false, nil, nil},
		{"the service serves other bytes at the head's version", (*signinWorld).confirmation, func(_ *testing.T, w *signinWorld) {
			w.fake.chain.mu.Lock()
			defer w.fake.chain.mu.Unlock()
			w.fake.chain.versions[7] = w.fake.chain.versions[6]
		}, 0, "", false, false, errSigninOtherHead, nil},
		{"the signer answers a recovery baseline once the confirmation matched", (*signinWorld).confirmation, func(_ *testing.T, w *signinWorld) {
			w.app.followServed, w.app.follow = false, scriptedLine("recovery 7 "+w.fake.head)
		}, 0, "", false, true, errSignerFollows, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var shape []func(*policydoc.Doc)
			if tc.shape != nil {
				shape = append(shape, tc.shape)
			}
			w := newSigninWorld(t, false, shape...)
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
			signed := time.Unix(int64(w.record(t).TS), 0) //nolint:gosec // G115: the record's ts is this run's own clock
			w.publisher.Admin.Now = func() time.Time { return signed.Add(tc.late) }
			err := w.run()
			switch {
			case tc.stop == "":
				if !errors.Is(err, tc.refusal) || w.stdout.Len() != 0 {
					t.Fatalf("the confirming run = %v with %s, want %v at exit 1, printing nothing", err, w.stdout.String(), tc.refusal)
				}
			case (tc.stop == join.SigninEndJoined) != (err == nil) || (err != nil && !errors.Is(err, machine.ErrSetupWaiting)) || w.stop() != tc.stop:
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
