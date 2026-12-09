package closure

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenant      = "123e4567-e89b-42d3-a456-426614174000"
	otherTenant = "223e4567-e89b-42d3-a456-426614174000"
)

var epoch = time.Unix(1_800_000_000, 0)

func edSigner(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess closure test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

var (
	mac, phone, backup, read = edSigner(1), edSigner(2), edSigner(3), sshsigtest.P384("tlmaccess closure test key 4")
)

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func admin(label string, s ssh.Signer, kind string) policydoc.AdminKey {
	return policydoc.AdminKey{Key: keyLine(s.PublicKey()), Label: label, Kind: kind}
}

func device(label string, s ssh.Signer) policydoc.AdminKey {
	return admin(label, s, signer.StorageSE)
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	scratch := sshsigtest.ScratchDir(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type chain struct{ previous, head policydoc.Parsed }

func newChain(t *testing.T, v sigdoc.Verifier, tenantID string, threshold uint64, admins ...policydoc.AdminKey) chain {
	t.Helper()
	first := headAt(t, v, tenantID, 1, "", threshold, admins)
	return chain{previous: first, head: headAt(t, v, tenantID, 2, first.Hash(), threshold, admins)}
}

func headAt(t *testing.T, v sigdoc.Verifier, tenantID string, version uint64, previous string, threshold uint64, admins []policydoc.AdminKey) policydoc.Parsed {
	t.Helper()
	hosts, err := policydoc.NewEntries(policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{}})
	if err != nil {
		t.Fatal(err)
	}
	d := policydoc.Doc{Tenant: tenantID, Version: version, Previous: previous, Expires: epoch.Unix() + 7*24*3600,
		AdminKeys: policydoc.NewList(admins...), AdminThreshold: threshold, Hosts: hosts,
		ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: keyLine(read.PublicKey()), Device: "mac"}),
		Grants:   policydoc.NewList(policydoc.Grant{Who: policydoc.OwnerWho, As: "ops", On: "*"})}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(mac, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := v.VerifyAll(t.Context(), []ssh.PublicKey{mac.PublicKey()}, policydoc.Namespace, raw, [][]byte{sig}, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policydoc.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testService(t *testing.T) *svc.Service {
	t.Helper()
	s, err := svc.New("https://coordinator.example.test", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func candidateOf(t *testing.T, tenantID string, named readauth.Named, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	aud, err := readauth.Audience(tenantID, testService(t))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := readauth.ClosurePayload(aud, named, epoch)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: doc}
	for _, s := range signers {
		sig, err := sshsig.Sign(s, readauth.ClosureNamespace, doc)
		if err != nil {
			t.Fatal(err)
		}
		e.Sigs = append(e.Sigs, sig)
	}
	return e
}

func namedOf(p policydoc.Parsed) readauth.Named {
	return readauth.Named{Head: p.Hash(), Version: p.Doc().Version}
}

type countingSigner struct {
	ssh.Signer
	signs *atomic.Int32
}

func (s countingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	s.signs.Add(1)
	return s.Signer.Sign(r, data)
}

type keySigner struct{ s ssh.Signer }

func (k keySigner) SignClosure(doc []byte) ([]byte, error) {
	return sshsig.Sign(k.s, readauth.ClosureNamespace, doc)
}

type answer struct {
	resp  *ownerv1.PostClosureResponse
	err   error
	lapse time.Duration
}

func refusedAs(reason ownerv1.Refusal) answer {
	return answer{resp: &ownerv1.PostClosureResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: reason.Enum()}}
}

var (
	stored    = answer{resp: &ownerv1.PostClosureResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}}
	deleted   = answer{resp: &ownerv1.PostClosureResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Deleted: true}}
	repeated  = answer{resp: &ownerv1.PostClosureResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, Deleted: true}}
	noReply   = answer{err: connect.NewError(connect.CodeUnavailable, "down")}
	noReplyAt = answer{err: noReply.err, lapse: 301 * time.Second} // the closure's life is 300 seconds
	notKnownA = answer{err: fmt.Errorf("the closure could not be sent again: %w", coordinator.ErrNotKnown)}
	stale     = answer{resp: &ownerv1.PostClosureResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: ownerv1.Refusal_REFUSAL_STALE.Enum()}}
)

type fakeHeld struct {
	tenant     string
	service    *svc.Service
	head       policydoc.Parsed
	verifier   sigdoc.Verifier
	candidate  *commonv1.Entry
	methodsErr error
	label      string
	key        ssh.Signer
	file       bool
	signer     Signer
	answers    []answer
	now        time.Time

	signs    atomic.Int32
	calls    []string
	posted   []*commonv1.Entry
	released bool
	touches  touchLog
}

type touchLog []string

func (l *touchLog) Write(p []byte) (int, error) {
	*l = append(*l, strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

func (l *touchLog) mark(what string) { *l = append(*l, "<"+what+">") }

func (h *fakeHeld) Tenant() string                 { return h.tenant }
func (h *fakeHeld) Service() (*svc.Service, error) { return h.service, nil }

func (h *fakeHeld) Head(context.Context) (policydoc.Parsed, sigdoc.Verifier, error) {
	h.calls = append(h.calls, "head")
	return h.head, h.verifier, nil
}

func (h *fakeHeld) Candidate(context.Context) (*commonv1.Entry, error) {
	h.calls = append(h.calls, "candidate")
	return h.candidate, nil
}

func (h *fakeHeld) Methods(context.Context) (*ownerv1.ListSignInMethodsResponse, error) {
	h.calls = append(h.calls, "methods")
	if h.methodsErr != nil {
		return nil, h.methodsErr
	}
	email := "owner@example.test"
	return &ownerv1.ListSignInMethodsResponse{AccountCreatedAt: uint64(epoch.Unix()) - 86400, //nolint:gosec // a positive test time
		Methods: []*ownerv1.SignInMethod{{Kind: "google", Email: &email}}}, nil
}

func (h *fakeHeld) Key() (Key, error) {
	if h.key == nil {
		return Key{}, nil
	}
	return Key{Label: h.label, Pub: h.key.PublicKey(), File: h.file}, nil
}

func (h *fakeHeld) Asking(what string) string { return signer.Config{Kind: signer.KindSK}.Asking(what) }

func (h *fakeHeld) Open(context.Context) (Signer, error) {
	h.calls = append(h.calls, "open")
	h.touches.mark("open")
	if h.signer != nil {
		return h.signer, nil
	}
	g := gate.New(countingSigner{Signer: h.key, signs: &h.signs})
	return gateSigner{g: g}, nil
}

func (h *fakeHeld) Post(_ context.Context, closure *commonv1.Entry) (*ownerv1.PostClosureResponse, error) {
	h.posted = append(h.posted, closure)
	h.touches.mark("post")
	if len(h.answers) == 0 {
		return nil, errors.New("the fake has no answer for this post")
	}
	a := h.answers[0]
	h.answers = h.answers[1:]
	h.now = h.now.Add(a.lapse)
	return a.resp, a.err
}

func (h *fakeHeld) Release() { h.released = true }

type ender struct {
	calls int
	err   error
}

func (e *ender) End(_ context.Context, tenantID string) (*publish.EndReport, error) {
	e.calls++
	if e.err != nil {
		return &publish.EndReport{Ended: true, Failed: []string{"/owner-ended"}}, e.err
	}
	return &publish.EndReport{Ended: true, Removed: []string{"/owner-ended-" + tenantID[:8]}}, nil
}

func TestCloseSignsAndErasesOnlyWhatTheNeedAndTheServiceSupport(t *testing.T) {
	v := newVerifier(t)
	two := newChain(t, v, tenant, 2, device("mac", mac), device("phone", phone), admin("backup", backup, policydoc.KindRecovery))
	one := newChain(t, v, tenant, 1, device("mac", mac), device("phone", phone), admin("backup", backup, policydoc.KindRecovery))
	short := newChain(t, v, tenant, 2, device("mac", mac), admin("backup", backup, policydoc.KindRecovery))
	other := newChain(t, v, otherTenant, 1, device("mac", mac), device("phone", phone))
	yes := func(Result) error { return nil }
	tests := []struct {
		name    string
		head    policydoc.Parsed
		edit    func(t *testing.T, h *fakeHeld)
		in      Input
		answers []answer
		endErr  error
		wantErr error
		signs   int32
		posts   int
		ends    int
		deleted bool
		touches touchLog
		lateYes time.Duration
		screen  bool
	}{
		{name: "a closure that this device's signature completes is posted, and the account is ended once",
			head: one.head, in: Input{Ask: yes}, answers: []answer{deleted}, signs: 1, posts: 1, ends: 1, deleted: true},
		{name: "a device co-signs the candidate of another device and the closure completes",
			head: two.head, edit: func(t *testing.T, h *fakeHeld) { h.candidate = candidateOf(t, tenant, namedOf(two.head), phone) },
			in: Input{Ask: yes}, answers: []answer{deleted}, signs: 1, posts: 1, ends: 1, deleted: true},
		{name: "a short post stores the candidate, which waits for another device, and erases nothing",
			head: two.head, in: Input{Ask: yes}, answers: []answer{stored}, signs: 1, posts: 1},
		{name: "a post whose answer was lost is sent again, and its deleted ends the account once",
			head: one.head, in: Input{Ask: yes}, answers: []answer{noReply, repeated}, signs: 1, posts: 2, ends: 1, deleted: true,
			touches: touchLog{
				"Signing " + askSign + ". Touch your key.", "<open>",
				"Signing " + askPost + ". Touch your key.", "<post>",
				"Signing " + askResend + ". Touch your key.", "<post>"}},
		{name: "an end that fails part way is the stop end-failed with the tenant gone",
			head: one.head, in: Input{Ask: yes}, answers: []answer{deleted}, endErr: errors.New("a key could not be ended"),
			wantErr: ErrEndFailed, signs: 1, posts: 1, ends: 1, deleted: true},
		{name: "a refusal as Head is the stop head-moved",
			head: one.head, in: Input{Ask: yes}, answers: []answer{stale}, wantErr: ErrHeadMoved, signs: 1, posts: 1},
		{name: "a refusal as Expired is the stop expired",
			head: one.head, in: Input{Ask: yes}, answers: []answer{refusedAs(ownerv1.Refusal_REFUSAL_EXPIRED)}, wantErr: ErrExpired, signs: 1, posts: 1},
		{name: "a refusal as Window is the stop clock-off",
			head: one.head, in: Input{Ask: yes}, answers: []answer{refusedAs(ownerv1.Refusal_REFUSAL_WINDOW)}, wantErr: ErrClockOff, signs: 1, posts: 1},
		{name: "a refusal of a reason that this build doesn't know is the stop refused",
			head: one.head, in: Input{Ask: yes}, answers: []answer{refusedAs(ownerv1.Refusal(1 << 20))}, wantErr: ErrRefused, signs: 1, posts: 1},
		{name: "a run with no question shows the screen before the key opens",
			head: one.head, in: Input{ConfirmHead: one.head.Hash()}, answers: []answer{deleted}, signs: 1, posts: 1, ends: 1, deleted: true, screen: true},

		{name: "nothing is signed for a head that can't close",
			head: short.head, in: Input{Ask: yes}, wantErr: ErrTooFewDevices},
		{name: "a candidate of another account, signed by a device key that both accounts hold, is refused and nothing is signed",
			head: one.head, edit: func(t *testing.T, h *fakeHeld) { h.candidate = candidateOf(t, otherTenant, namedOf(other.head), phone) },
			in: Input{Ask: yes}, wantErr: ErrCandidateRefused},
		{name: "a candidate that only a recovery key signed is refused, because a recovery key is no closure key",
			head: one.head, edit: func(t *testing.T, h *fakeHeld) { h.candidate = candidateOf(t, tenant, namedOf(one.head), backup) },
			in: Input{Ask: yes}, wantErr: ErrCandidateRefused},
		{name: "a candidate of the previous head is refused and nothing is signed",
			head: two.head, edit: func(t *testing.T, h *fakeHeld) { h.candidate = candidateOf(t, tenant, namedOf(two.previous), phone) },
			in: Input{Ask: yes}, wantErr: ErrCandidateRefused},
		{name: "a yes for the previous head signs nothing",
			head: one.head, in: Input{ConfirmHead: one.previous.Hash()}, wantErr: ErrHeadNotConfirmed},
		{name: "a signature by a key other than this device's admin key, a read key's, is not posted",
			head: one.head, edit: func(_ *testing.T, h *fakeHeld) { h.signer = keySigner{read} }, in: Input{Ask: yes}, wantErr: errNotOwnKey},
		{name: "a recovery key that signs for this device never stands for a device, so nothing is signed",
			head: one.head, edit: func(_ *testing.T, h *fakeHeld) { h.label, h.key = "backup", backup }, in: Input{Ask: yes}},
		{name: "a yes that comes after the closure's life ends the run before the key opens",
			head: one.head, in: Input{Ask: yes}, lateYes: 301 * time.Second, wantErr: ErrExpired},
		{name: "a post that gets no answer past the closure's life is not sent again",
			head: one.head, in: Input{Ask: yes}, answers: []answer{noReplyAt}, wantErr: ErrExpired, signs: 1, posts: 1},
		{name: "a first post that the service no longer knows says so and erases nothing",
			head: one.head, in: Input{Ask: yes}, answers: []answer{notKnownA}, wantErr: ErrNotKnown, signs: 1, posts: 1},
		{name: "a post that gets no verdict twice erases nothing",
			head: one.head, in: Input{Ask: yes}, answers: []answer{noReply, noReply}, wantErr: ErrService, signs: 1, posts: 2},
		{name: "a resend that the service no longer knows erases nothing",
			head: one.head, in: Input{Ask: yes}, answers: []answer{noReply, notKnownA}, wantErr: ErrNotKnown, signs: 1, posts: 2},
		{name: "a deleted to a post that falls short of the need erases nothing",
			head: two.head, in: Input{Ask: yes}, answers: []answer{deleted}, wantErr: ErrNotKnown, signs: 1, posts: 1},
		{name: "a methods read that fails ends the run before anything is signed",
			head: one.head, edit: func(_ *testing.T, h *fakeHeld) { h.methodsErr = connect.NewError(connect.CodeUnavailable, "down") },
			in: Input{Ask: yes}, wantErr: ErrMethodsUnread},
		{name: "the preview signs nothing", head: one.head, in: Input{Preview: true}},
		{name: "the owner's no signs nothing", head: one.head, in: Input{Ask: func(Result) error { return ErrDeclined }}, wantErr: ErrDeclined},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHeld{tenant: tenant, service: testService(t), head: tt.head, verifier: v, label: "mac", key: mac, answers: tt.answers, now: epoch}
			if tt.edit != nil {
				tt.edit(t, h)
			}
			e := &ender{err: tt.endErr}
			flow := Flow{Hold: func(context.Context) (Held, error) { return h, nil }, End: e.End, Now: func() time.Time { return h.now }, Err: &h.touches}
			in := tt.in
			in.Tenant = tenant
			if tt.lateYes > 0 {
				in.Ask = func(Result) error { h.now = h.now.Add(tt.lateYes); return nil }
			}
			res, err := flow.Run(t.Context(), in)
			if !errors.Is(err, tt.wantErr) || (err == nil) != (tt.wantErr == nil) {
				t.Fatalf("Run = %v, want %v", err, tt.wantErr)
			}
			if h.signs.Load() != tt.signs || len(h.posted) != tt.posts || e.calls != tt.ends || res.Deleted != tt.deleted {
				t.Errorf("signed %d, posted %d, ended %d, deleted %v; want %d, %d, %d, %v", h.signs.Load(), len(h.posted), e.calls, res.Deleted, tt.signs, tt.posts, tt.ends, tt.deleted)
			}
			if tt.posts > 1 && string(h.posted[1].GetObject()) != string(h.posted[0].GetObject()) {
				t.Error("the resend sent other bytes than the post")
			}
			if tt.touches != nil && !slices.Equal(h.touches, tt.touches) {
				t.Errorf("the run said and touched in the order %q, want %q", []string(h.touches), []string(tt.touches))
			}
			if tt.screen {
				open := slices.Index(h.touches, "<open>")
				if shown := slices.Index(h.touches, warning); shown < 0 || open < 0 || shown > open || !strings.HasPrefix(h.touches[0], "This closes your Tilism Access account") {
					t.Errorf("the run said and touched in the order %q, want the screen, with its warning, before the key opens", []string(h.touches))
				}
			}
			if !h.released {
				t.Error("the run kept the owner locks")
			}
		})
	}
}

func TestStepOneRefusesBeforeAnythingIsRead(t *testing.T) {
	tests := []struct {
		name   string
		tenant string
		file   bool
		want   error
	}{
		{"another account's T", otherTenant, false, ErrOtherTenant},
		{"a key file that signs for this device", tenant, true, ErrKeyFile},
	}
	v := newVerifier(t)
	one := newChain(t, v, tenant, 1, device("mac", mac), device("phone", phone))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHeld{tenant: tenant, service: testService(t), head: one.head, verifier: v, label: "mac", key: mac, file: tt.file}
			flow := Flow{Hold: func(context.Context) (Held, error) { return h, nil }, Now: func() time.Time { return epoch }, Err: io.Discard}
			res, err := flow.Run(t.Context(), Input{Tenant: tt.tenant, Ask: func(Result) error { return nil }})
			if !errors.Is(err, tt.want) || res.Followed {
				t.Fatalf("Run = %v with the head followed: %v, want %v before it", err, res.Followed, tt.want)
			}
			if len(h.calls) > 0 {
				t.Errorf("the run asked for %v, want nothing", h.calls)
			}
		})
	}
}
