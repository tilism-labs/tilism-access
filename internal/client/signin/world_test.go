package signin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	site   = "https://console.example.com"
	runID  = "UlVOUlVOUlVOUlVOUlVOUlVOUlVOUlVOUlVOUlVOUlU"
	code   = "Q09ERUNPREVDT0RFQ09ERUNPREVDT0RFQ09ERUNPREU"
)

var epoch = time.Unix(appliedAt, 0)

const appliedAt = 1_800_000_000

type applyAnswer struct {
	err            error
	dropAfterApply bool
	verdict        ownerv1.UploadVerdict
	refusal        ownerv1.Refusal
}

type fake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	mu         sync.Mutex
	record     *ownerv1.MethodRecord
	startErr   error
	finishDrop bool
	answers    []applyAnswer
	methods    *ownerv1.ListSignInMethodsResponse

	starts    []*ownerv1.StartMethodAddRequest
	finishes  []*ownerv1.FinishMethodAddRequest
	applies   [][]byte
	sigs      [][]byte
	applied   [][]byte
	challenge string
}

func (f *fake) StartMethodAdd(_ context.Context, req *ownerv1.StartMethodAddRequest) (*ownerv1.StartMethodAddResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, req)
	if f.startErr != nil {
		return nil, f.startErr
	}
	f.challenge = req.GetCodeChallenge()
	return &ownerv1.StartMethodAddResponse{Run: runID}, nil
}

func (f *fake) FinishMethodAdd(_ context.Context, req *ownerv1.FinishMethodAddRequest) (*ownerv1.FinishMethodAddResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finishes = append(f.finishes, req)
	chal, err := readauth.S256(req.GetCodeVerifier())
	if err != nil || chal != f.challenge || req.GetRun() != runID || req.GetCode() != code || len(f.finishes) > 1 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "not the run's code")
	}
	if f.finishDrop {
		return nil, connect.NewError(connect.CodeUnavailable, "lost after the redeem")
	}
	return &ownerv1.FinishMethodAddResponse{Record: f.record}, nil
}

func (f *fake) ApplyMethodChange(_ context.Context, req *ownerv1.ApplyMethodChangeRequest) (*ownerv1.ApplyMethodChangeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applies = append(f.applies, req.GetChange().GetPayload())
	f.sigs = append(f.sigs, req.GetChange().GetSig())
	a := applyAnswer{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
	if slices.ContainsFunc(f.applied, func(p []byte) bool { return bytes.Equal(p, req.GetChange().GetPayload()) }) {
		a.verdict = ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
	}
	if n := len(f.applies) - 1; n < len(f.answers) {
		a = f.answers[n]
	}
	if a.err != nil {
		return nil, a.err
	}
	if a.verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED {
		f.applied = append(f.applied, req.GetChange().GetPayload())
	}
	if a.dropAfterApply {
		f.applied = append(f.applied, req.GetChange().GetPayload())
		return nil, connect.NewError(connect.CodeUnavailable, "lost after the apply")
	}
	resp := &ownerv1.ApplyMethodChangeResponse{Verdict: a.verdict}
	if a.verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		resp.Refusal = a.refusal.Enum()
	}
	return resp, nil
}

func (f *fake) ListSignInMethods(context.Context, *ownerv1.ListSignInMethodsRequest) (*ownerv1.ListSignInMethodsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.methods, nil
}

func (f *fake) counts() (starts, finishes, applies int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.starts), len(f.finishes), len(f.applies)
}

type world struct {
	t              *testing.T
	co             *fake
	acct           keys.Account
	head           policydoc.Doc
	admin          ssh.Signer
	read           ssh.Signer
	out            *bytes.Buffer
	answer         string
	choice         string
	dir            string
	terminalSigner bool
}

func newWorld(t *testing.T) *world {
	t.Helper()
	co := &fake{}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), co)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(next)
	t.Cleanup(ts.Close)
	service, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	admin := newSigner(t)
	head := policydoc.Doc{Tenant: tenant, Services: policydoc.Services{ConsoleURL: site},
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: keyLine(admin.PublicKey()), Label: "mac"})}
	return &world{t: t, co: co, head: head, admin: admin, read: newSigner(t), out: &bytes.Buffer{}, answer: "y", dir: t.TempDir(),
		acct: keys.Account{Tenant: tenant, URL: service.URL(), Pin: service.Pin().String()}}
}

func (w *world) owner() Owner {
	return Owner{
		Hold:    func(context.Context, time.Duration) (Held, error) { return held{w}, nil },
		Open:    w.browser,
		Confirm: func(string) (bool, error) { return w.answer == "y", nil },
		Ask:     func(string) (string, error) { return w.choice, nil },
		Out:     w.out, Now: func() time.Time { return epoch },
	}
}

func (w *world) appOwner() Owner {
	o := w.owner()
	o.Approval, o.Open, o.Confirm, o.Ask = SignerWindow(false), nil, nil, nil
	return o
}

func (w *world) browser(_ context.Context, page string) error {
	u, err := url.Parse(page)
	if err != nil || u.Scheme+"://"+u.Host != site || u.Query().Get("purpose") != "add" || u.Query().Get("tenant") != tenant {
		w.t.Errorf("the hand-off opened %q, not the add's page at the head's console", page)
		return errors.New("wrong page")
	}
	q := u.Query()
	provider := w.co.record.GetProvider()
	cb := "http://127.0.0.1:" + q.Get("port") + "/callback?code=" + code + "&provider=" + provider + "&state=" + q.Get("state")
	go func() {
		resp, err := http.Get(cb) //nolint:gosec,noctx // the test's own loopback listener
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	return nil
}

type held struct{ w *world }

func (h held) Account() keys.Account { return h.w.acct }
func (h held) Call(aud, proc string, body []byte) (string, error) {
	return readauth.MakeCall(h.w.read, aud, proc, body, epoch)
}
func (h held) Read(aud, proc string, _ []byte) (string, error) {
	return readauth.Make(h.w.read, aud, proc, epoch)
}
func (h held) Head(context.Context) (policydoc.Doc, error)     { return h.w.head, nil }
func (h held) SigningGate(context.Context) (*gate.Gate, error) { return gate.New(h.w.admin), nil }
func (h held) Asking(what string) string                       { return "Signing " + what + "." }
func (h held) AppHoldsKeys() bool                              { return !h.w.terminalSigner }
func (h held) SignerKey() (ssh.PublicKey, error)               { return h.w.admin.PublicKey(), nil }
func (h held) Dir() string                                     { return h.w.dir }
func (h held) Release()                                        {}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(k ssh.PublicKey) string { return string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(k))) }

func googleRecord(email string) *ownerv1.MethodRecord {
	r := &ownerv1.MethodRecord{Provider: "google", Subject: proto.String("110169484474386276334")}
	if email != "" {
		r.Email = proto.String(email)
	}
	return r
}

func githubRecord(login string) *ownerv1.MethodRecord {
	r := &ownerv1.MethodRecord{Provider: "github", Subject: proto.String("583231")}
	if login != "" {
		r.Login = proto.String(login)
	}
	return r
}

func appleRecord(email string) *ownerv1.MethodRecord {
	return &ownerv1.MethodRecord{Provider: "apple", Subject: proto.String("001234.abcdef.0123"), Email: proto.String(email)}
}

func passkeyRecord() *ownerv1.MethodRecord {
	return &ownerv1.MethodRecord{Provider: "passkey", Credential: proto.String("AAECAwQFBgcICQoLDA0ODw"),
		KeyHash: proto.String("sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881")}
}

func (w *world) assertNoSecret(texts ...string) {
	w.t.Helper()
	w.co.mu.Lock()
	secrets := []string{runID, code}
	for _, f := range w.co.finishes {
		secrets = append(secrets, f.GetCodeVerifier())
	}
	for _, s := range w.co.sigs {
		secrets = append(secrets, string(s), strings.Split(string(s), "\n")[1])
	}
	w.co.mu.Unlock()
	for _, text := range texts {
		for _, s := range secrets {
			if s != "" && strings.Contains(text, s) {
				w.t.Errorf("the output holds a secret of the run: %q", text)
			}
		}
	}
}
