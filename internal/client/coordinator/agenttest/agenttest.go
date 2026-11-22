// Package agenttest is a fake coordination service for the tests of the agent's commands that holds every call to the token
// rules of the spec and keeps what it receives. It checks signatures with the real verifier of the build image, so a test
// that uses it runs only under make.
package agenttest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const maxBody = 1 << 20

type Verifier interface {
	VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error)
}

var _ Verifier = (*sshsig.OpenSSHVerifier)(nil)

// NewVerifier is the dual verifier of the build image. Outside the image the test is skipped, and inside it the test
// fails.
func NewVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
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
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

type Config struct {
	Tenant   string
	Agent    string
	Key      ssh.PublicKey
	Now      func() time.Time
	Verifier Verifier
}

type Call struct {
	Procedure string
	// Header is the name of the header that carried the token, [readauth.Header] or [readauth.CallHeader], and empty when no
	// token was sent.
	Header string
	Body   []byte
}

// Fake is the fake service. Its methods are safe for the goroutines of a test.
type Fake struct {
	cfg     Config
	service *svc.Service
	kinds   map[string]string

	mu       sync.Mutex
	calls    []Call
	rejected []string
	created  []agentdoc.Request
	asked    []agentdoc.Ask
	reset    bool
	onCreate func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error)
	onWait   func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error)
	policies map[uint64]*commonv1.Entry
	onPolicy func(version uint64)
	onCert   func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error)
}

func New(t testing.TB, c Config) *Fake {
	t.Helper()
	f := &Fake{cfg: c, kinds: tokenKinds()}
	server := wire.NewServer()
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), handler{f: f})
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(f.checked(next))
	t.Cleanup(ts.Close)
	if f.service, err = svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", ""); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *Fake) Service() *svc.Service { return f.service }

// ResetConnections makes the fake read each request in full and then drop the connection with no answer, until it is called
// again with false.
func (f *Fake) ResetConnections(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reset = on
}

// OnCreate sets what the fake answers to a CreateRequest whose token and document verified. With none, the fake stores the
// request.
func (f *Fake) OnCreate(h func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onCreate = h
}

// OnWait sets what the fake answers to a WaitRequest whose token verified, and with none the fake answers Unimplemented.
// The handler never holds, so a test that wants time to pass moves its own clock in it.
func (f *Fake) OnWait(h func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onWait = h
}

// ServePolicies sets the versions of the owner's policy chain that GetPolicy answers. A version that is not there is
// `not_found`, and with none set GetPolicy is Unimplemented.
func (f *Fake) ServePolicies(versions map[uint64]*commonv1.Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policies = versions
}

// OnGetPolicy sets a function that runs on each GetPolicy call before the fake answers, with the version that was asked for. It
// runs on the server's goroutine and holds no lock of the fake, so it may call the fake but must guard against asking itself
// again.
func (f *Fake) OnGetPolicy(h func(version uint64)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onPolicy = h
}

// OnRequestCert sets what the fake answers to a RequestCert whose token and ask verified: h gets the call's context, which
// ends when the client gives up, and the ask as [agentdoc.VerifyAsk] decodes it. With none, the fake answers
// `unimplemented`.
func (f *Fake) OnRequestCert(h func(ctx context.Context, ask agentdoc.Ask) (*agentv1.RequestCertResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onCert = h
}

// Asked is each ask that a RequestCert carried and that verified under the agent's key in its namespace, in order.
func (f *Fake) Asked() []agentdoc.Ask {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]agentdoc.Ask(nil), f.asked...)
}

// Calls is every request that reached the fake, in order, the refused ones included.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

func (f *Fake) Bodies() [][]byte {
	var out [][]byte
	for _, c := range f.Calls() {
		out = append(out, c.Body)
	}
	return out
}

// Rejected is why the fake refused the token of each request that it refused, in order.
func (f *Fake) Rejected() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.rejected...)
}

// Created is each request that a CreateRequest carried and that verified under the agent's key in its namespace, in
// order.
func (f *Fake) Created() []agentdoc.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]agentdoc.Request(nil), f.created...)
}

// tokenKinds says which header each procedure of AgentService takes: a procedure with no side effects takes a read
// token, and every other a call token.
func tokenKinds() map[string]string {
	service := agentv1.File_tilism_access_agent_v1_agent_proto.Services().ByName("AgentService")
	kinds := map[string]string{}
	for i := range service.Methods().Len() {
		method := service.Methods().Get(i)
		header := readauth.CallHeader
		if opts, ok := method.Options().(*descriptorpb.MethodOptions); ok && opts.GetIdempotencyLevel() == descriptorpb.MethodOptions_NO_SIDE_EFFECTS {
			header = readauth.Header
		}
		kinds["/"+string(service.FullName())+"/"+string(method.Name())] = header
	}
	return kinds
}

// checked records each request and holds its token to the rules before it passes it to next. A token that fails is
// answered 401, which a client reads as `unauthenticated`.
func (f *Fake) checked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		header := f.tokenHeader(r)
		f.mu.Lock()
		f.calls = append(f.calls, Call{Procedure: r.URL.Path, Header: header, Body: body})
		reset := f.reset
		f.mu.Unlock()
		if reset {
			f.drop(w)
			return
		}
		if err := f.checkToken(r, header, body); err != nil {
			f.mu.Lock()
			f.rejected = append(f.rejected, err.Error())
			f.mu.Unlock()
			http.Error(w, "the token is not good", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

func (f *Fake) drop(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// tokenHeader is the header of the token that r carries, or empty. A request with both counts as holding the call token,
// which the check then refuses for a procedure that takes a read token.
func (f *Fake) tokenHeader(r *http.Request) string {
	switch {
	case r.Header.Get(readauth.CallHeader) != "":
		return readauth.CallHeader
	case r.Header.Get(readauth.Header) != "":
		return readauth.Header
	}
	return ""
}

func (f *Fake) checkToken(r *http.Request, header string, body []byte) error {
	want, known := f.kinds[r.URL.Path]
	switch {
	case !known:
		return fmt.Errorf("%s is no procedure of AgentService", r.URL.Path)
	case header != want:
		return fmt.Errorf("%s takes the token in %q, and the request has %q", r.URL.Path, want, header)
	case r.Header.Get(coordinator.TenantHeader) != f.cfg.Tenant:
		return fmt.Errorf("the tenant header is %q", r.Header.Get(coordinator.TenantHeader))
	}
	expect := readauth.Expect{Tenant: f.cfg.Tenant, Services: []*svc.Service{f.service}, Procedure: r.URL.Path, Now: f.cfg.Now()}
	if header == readauth.CallHeader {
		tok, err := readauth.ParseCall(r.Header.Get(header))
		if err != nil {
			return err
		}
		if err = tok.Check(expect); err == nil {
			_, err = tok.Verify(r.Context(), f.cfg.Verifier, f.cfg.Key)
		}
		if err == nil {
			_, err = tok.CheckBody(body, f.cfg.Key)
		}
		return err
	}
	tok, err := readauth.Parse(r.Header.Get(header))
	if err != nil {
		return err
	}
	if err = tok.Check(expect); err == nil {
		_, err = tok.Verify(r.Context(), f.cfg.Verifier, f.cfg.Key)
	}
	return err
}

type handler struct {
	agentv1connect.UnimplementedAgentServiceHandler
	f *Fake
}

func (h handler) CreateRequest(ctx context.Context, req *agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
	doc, err := agentdoc.VerifyRequest(ctx, h.f.cfg.Verifier, agentdoc.Expect{Key: h.f.cfg.Key, Tenant: h.f.cfg.Tenant, Agent: h.f.cfg.Agent},
		req.GetRequest().GetPayload(), req.GetRequest().GetSig())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	h.f.mu.Lock()
	h.f.created = append(h.f.created, doc)
	script := h.f.onCreate
	h.f.mu.Unlock()
	if script != nil {
		return script(req)
	}
	id, state := doc.ID, ownerv1.RequestState_REQUEST_STATE_PENDING
	return &agentv1.CreateRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Id: &id, State: &state}, nil
}

func (h handler) WaitRequest(_ context.Context, req *agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
	h.f.mu.Lock()
	script := h.f.onWait
	h.f.mu.Unlock()
	if script == nil {
		return h.UnimplementedAgentServiceHandler.WaitRequest(context.Background(), req)
	}
	return script(req)
}

// GetPolicy answers from the versions of [Fake.ServePolicies]. It does not read `if_not`, because the agent's follower sends
// none.
func (h handler) GetPolicy(_ context.Context, req *agentv1.AgentServiceGetPolicyRequest) (*agentv1.AgentServiceGetPolicyResponse, error) {
	h.f.mu.Lock()
	versions, hook := h.f.policies, h.f.onPolicy
	h.f.mu.Unlock()
	if hook != nil {
		hook(req.GetVersion())
	}
	if versions == nil {
		return h.UnimplementedAgentServiceHandler.GetPolicy(context.Background(), req)
	}
	entry, ok := versions[req.GetVersion()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no such version")
	}
	return &agentv1.AgentServiceGetPolicyResponse{Policy: entry}, nil
}

func (h handler) RequestCert(ctx context.Context, req *agentv1.RequestCertRequest) (*agentv1.RequestCertResponse, error) {
	ask, err := agentdoc.VerifyAsk(ctx, h.f.cfg.Verifier, agentdoc.Expect{Key: h.f.cfg.Key, Tenant: h.f.cfg.Tenant, Agent: h.f.cfg.Agent},
		req.GetAsk().GetPayload(), req.GetAsk().GetSig())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	h.f.mu.Lock()
	h.f.asked = append(h.f.asked, ask)
	script := h.f.onCert
	h.f.mu.Unlock()
	if script == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, "the fake has no CA scripted")
	}
	return script(ctx, ask)
}

type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// AssertNoSecret fails t when a body holds the agent's private key, whose OpenSSH form is plain, in any spelling that a bug
// could put it in. A body is also read inside each base64 string of its JSON, to the depth of a document inside a document.
func AssertNoSecret(t Reporter, bodies [][]byte, plain []byte) {
	t.Helper()
	raw, err := ssh.ParseRawPrivateKey(plain)
	if err != nil {
		t.Fatalf("the sealed key is not an OpenSSH key: %v", err)
	}
	priv, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		t.Fatalf("the sealed key is a %T, want an ed25519 key", raw)
	}
	var needles [][]byte
	for _, secret := range [][]byte{priv.Seed(), []byte(*priv)} {
		needles = append(needles, secret, []byte(hex.EncodeToString(secret)),
			[]byte(base64.StdEncoding.EncodeToString(secret)), []byte(base64.RawStdEncoding.EncodeToString(secret)))
	}
	needles = append(needles, bytes.TrimSpace(plain), []byte("OPENSSH PRIVATE KEY"))
	for i, body := range bodies {
		for _, view := range views(body, 3) {
			for _, needle := range needles {
				if bytes.Contains(view, needle) {
					t.Errorf("body %d holds the agent's private key (%d bytes of it, as it was spelt)", i, len(needle))
				}
			}
		}
	}
}

func views(b []byte, depth int) [][]byte {
	out := [][]byte{b}
	if depth == 0 {
		return out
	}
	var doc any
	if json.Unmarshal(b, &doc) != nil {
		return out
	}
	for _, s := range stringValues(doc) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(s); err == nil && len(dec) > 0 {
				out = append(out, views(dec, depth-1)...)
				break
			}
		}
	}
	return out
}

func stringValues(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			out = append(out, stringValues(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range v {
			out = append(out, stringValues(e)...)
		}
		return out
	}
	return nil
}
