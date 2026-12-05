package approve

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	helperEnv = "TILISM_APPROVE_TEST_HELPER"
	tenant    = "123e4567-e89b-42d3-a456-426614174000"
	reqID     = "0123456789abcdef0123456789abcdef"
	reason    = "rotate the logs of s1"
)

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

var epoch = time.Unix(1_800_000_000, 0)

const epochTS uint64 = 1_800_000_000

func edSigner(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess approve test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// coordinatorFake is the coordination service's GetPolicy, ListRequests and ApproveRequest over the real Connect handler
// types. It lists every request it holds as pending, even one that it has approved, as a service that is wrong or hostile
// can.
type coordinatorFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	service *svc.Service
	head    policydoc.Doc
	now     time.Time

	downApprove atomic.Bool
	noGet       atomic.Bool
	downPolicy  atomic.Bool
	downGet     atomic.Bool
	anyChange   atomic.Bool
	downLog     atomic.Bool

	raw    atomic.Pointer[rawAnswer]
	onCall atomic.Pointer[func()]

	mu        sync.Mutex
	policy    *commonv1.Entry
	before    []*commonv1.Entry
	listed    []*ownerv1.AccessRequest
	changes   []*ownerv1.OwnerChange
	getAnswer *ownerv1.AccessRequest
	lists     int
	pageSize  int
	approved  map[string][]byte
	denials   []denial
	denyWith  ownerv1.Refusal
	activity  []*ownerv1.ActivityEvent
	reads     int
}

func (f *coordinatorFake) ListActivity(context.Context, *ownerv1.ListActivityRequest) (*ownerv1.ListActivityResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.downLog.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	return &ownerv1.ListActivityResponse{Events: f.activity}, nil
}

type rawAnswer struct {
	status int
	body   string
}

type denial struct {
	id   string
	note *string
}

func (f *coordinatorFake) DenyRequest(_ context.Context, req *ownerv1.DenyRequestRequest) (*ownerv1.DenyRequestResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.denials = append(f.denials, denial{id: req.GetId(), note: req.Note})
	if f.denyWith != 0 {
		why := f.denyWith
		return &ownerv1.DenyRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	return &ownerv1.DenyRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
}

func (f *coordinatorFake) denied() []denial {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.denials)
}

func (f *coordinatorFake) GetPolicy(_ context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	if f.downPolicy.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch v := req.GetVersion(); {
	case req.Version == nil || v == f.head.Version:
		return &ownerv1.GetPolicyResponse{Policy: f.policy}, nil
	case v >= 1 && v <= uint64(len(f.before)):
		return &ownerv1.GetPolicyResponse{Policy: f.before[v-1]}, nil
	}
	return nil, connect.NewError(connect.CodeNotFound, "")
}

func (f *coordinatorFake) ListRequests(_ context.Context, req *ownerv1.OwnerServiceListRequestsRequest) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	start, _ := strconv.Atoi(req.GetAfter())
	page := f.listed[min(start, len(f.listed)):]
	resp := &ownerv1.OwnerServiceListRequestsResponse{}
	if f.pageSize > 0 && len(page) > f.pageSize {
		page = page[:f.pageSize]
		next := strconv.Itoa(start + f.pageSize)
		resp.Next = &next
	}
	if start == 0 {
		for _, c := range f.changes {
			resp.Requests = append(resp.Requests, &ownerv1.ListedRequest{Kind: &ownerv1.ListedRequest_OwnerChange{OwnerChange: c}})
		}
	}
	for _, r := range page {
		resp.Requests = append(resp.Requests, ownerv1.ListedAccess(r))
	}
	return resp, nil
}

func (f *coordinatorFake) GetRequest(_ context.Context, req *ownerv1.OwnerServiceGetRequestRequest) (*ownerv1.OwnerServiceGetRequestResponse, error) {
	if f.noGet.Load() {
		return nil, connect.NewError(connect.CodeUnimplemented, "")
	}
	if f.downGet.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getAnswer != nil {
		return &ownerv1.OwnerServiceGetRequestResponse{Request: ownerv1.ListedAccess(f.getAnswer)}, nil
	}
	for _, c := range f.changes {
		if c.GetId() == req.GetId() || f.anyChange.Load() {
			return &ownerv1.OwnerServiceGetRequestResponse{Request: &ownerv1.ListedRequest{Kind: &ownerv1.ListedRequest_OwnerChange{OwnerChange: c}}}, nil
		}
	}
	for _, listed := range f.listed {
		if doc, err := agentdoc.DecodeRequest(listed.GetRequest().GetPayload()); err == nil && doc.ID == req.GetId() {
			return &ownerv1.OwnerServiceGetRequestResponse{Request: ownerv1.ListedAccess(listed)}, nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, "")
}

func (f *coordinatorFake) ApproveRequest(_ context.Context, req *ownerv1.ApproveRequestRequest) (*ownerv1.ApproveRequestResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.downApprove.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	refused := func(why ownerv1.Refusal) (*ownerv1.ApproveRequestResponse, error) {
		return &ownerv1.ApproveRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	if have, ok := f.approved[req.GetId()]; ok {
		if bytes.Equal(have, req.GetCert()) {
			return &ownerv1.ApproveRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}, nil
		}
		return refused(ownerv1.Refusal_REFUSAL_STALE)
	}
	known := false
	pub, _ := ssh.ParsePublicKey(req.GetCert())
	cert, _ := pub.(*ssh.Certificate)
	for _, listed := range f.listed {
		doc, err := agentdoc.DecodeRequest(listed.GetRequest().GetPayload())
		if err != nil || doc.ID != req.GetId() {
			continue
		}
		known = true
		if approval.CheckOwnerCert(f.head, tenant, doc, cert, f.now) == nil {
			f.approved[req.GetId()] = bytes.Clone(req.GetCert())
			return &ownerv1.ApproveRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
		}
	}
	if known {
		return refused(ownerv1.Refusal_REFUSAL_INVALID)
	}
	return nil, connect.NewError(connect.CodeNotFound, "")
}

func (f *coordinatorFake) list(requests ...*ownerv1.AccessRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed = requests
}

func (f *coordinatorFake) answerEveryGetWith(doc *ownerv1.AccessRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getAnswer = doc
}

func (f *coordinatorFake) paged(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pageSize = n
}

func (f *coordinatorFake) certs() map[string][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return cloneCerts(f.approved)
}

func cloneCerts(m map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = bytes.Clone(v)
	}
	return out
}

type world struct {
	t        *testing.T
	admin    keys.Admin
	paths    localstate.Paths
	out      *bytes.Buffer
	co       *coordinatorFake
	verifier *sshsig.OpenSSHVerifier
	logPath  string

	skew        atomic.Int64
	afterAnswer func()
}

func (w *world) later(d time.Duration) { w.skew.Store(int64(d / time.Second)) }

func (w *world) publishes(t *testing.T, edit func(*policydoc.Doc)) {
	t.Helper()
	admin, err := ssh.NewSignerFromKey(signertest.PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	next := w.co.head
	next.Version, next.Previous = next.Version+1, policydoc.Hash(w.co.policy.GetObject())
	edit(&next)
	raw, err := policydoc.Encode(&next)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(admin, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	w.co.before = append(w.co.before, w.co.policy)
	w.co.head, w.co.policy = next, &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
}

type answerReader struct {
	io.Reader
	after func()
}

func (r answerReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.after != nil {
		r.after()
	}
	return n, err
}

func newWorld(t *testing.T) *world { return newWorldAt(t, 1) }

var phoneKey = edSigner(3)

func newWorldAt(t *testing.T, threshold uint64) *world {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	t.Setenv(helperEnv, "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	adminKey := signertest.PublicKey()
	admins := []policydoc.AdminKey{{Key: keyLine(adminKey), Label: "mac", Kind: signer.StorageSoftware}}
	if threshold > 1 {
		admins = append(admins, policydoc.AdminKey{Key: keyLine(phoneKey.PublicKey()), Label: "phone", Kind: "device"})
	}
	head := policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: epoch.Unix() + 7200,
		AdminKeys:      policydoc.NewList(admins...),
		AdminThreshold: threshold,
		Hosts: entries(
			policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}},
			policydoc.Entry[policydoc.Host]{Name: "s2", Value: policydoc.Host{Target: "owner@s2.example.test", RootAccount: "tlmroot"}},
		),
		Agents: entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(edSigner(1).PublicKey())}}),
		Roles: entries(
			policydoc.Entry[policydoc.Role]{Name: "chain", Value: policydoc.Role{Account: "svc", SudoAs: entries(policydoc.Entry[policydoc.List[string]]{Name: "ops", Value: policydoc.NewList("/usr/bin/id")})}},
			policydoc.Entry[policydoc.Role]{Name: "ops", Value: policydoc.Role{Account: "ops", Sudo: policydoc.NewList("/usr/bin/id")}},
		),
	}
	raw, err := policydoc.Encode(&head)
	if err != nil {
		t.Fatal(err)
	}
	cfg := signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()}
	g, err := gate.Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	g = g.WithBaseline(gate.Baseline{NewAccount: true})
	if err := g.Register(policydoc.Namespace, raw); err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(g, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	sigs := [][]byte{sig}
	if threshold > 1 {
		phoneSig, err := sshsig.Sign(phoneKey, policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, phoneSig)
	}
	logPath := filepath.Join(dir, "helper-calls")
	t.Setenv(signertest.LogEnv, logPath)

	readPub, readPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	readLine, err := ssh.NewPublicKey(readPub)
	if err != nil {
		t.Fatal(err)
	}
	co := &coordinatorFake{head: head, now: epoch, approved: map[string][]byte{}, policy: &commonv1.Entry{Object: raw, Sigs: sigs}}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), co)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(readauth.Header) == "" && r.Header.Get(readauth.CallHeader) == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		if hook := co.onCall.Load(); hook != nil {
			(*hook)()
		}
		if raw := co.raw.Load(); raw != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(raw.status)
			_, _ = io.WriteString(w, raw.body)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	if co.service, err = svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", ""); err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, out: &bytes.Buffer{}, co: co, logPath: logPath, verifier: newVerifier(t)}
	w.admin = keys.New(getenv)
	w.admin.Terminal, w.admin.In, w.admin.Out, w.admin.Err = true, strings.NewReader("y\n"), w.out, w.out
	w.admin.Now = func() time.Time { return epoch.Add(time.Duration(w.skew.Load()) * time.Second) }
	if w.paths, err = localstate.Resolve(getenv, "", ""); err != nil {
		t.Fatal(err)
	}
	state := keys.State{
		Keys:    []keys.Key{{Label: "mac", Pub: keyLine(adminKey), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware, Signer: cfg}},
		ReadKey: keyLine(readLine), ReadKeyStore: keystest.PlaceReadKey(t, &w.admin, w.paths.Owner, readPriv), Tenant: tenant, CoordinatorURL: co.service.URL(), CoordinatorPin: co.service.Pin().String(),
		Published: true, Head: &keys.Head{Version: 1, Hash: policydoc.Hash(raw), Threshold: threshold},
	}
	if threshold > 1 {
		state.Keys = append(state.Keys, keys.Key{Label: "phone", Pub: keyLine(phoneKey.PublicKey()), Storage: "device", Kind: "device"})
	}
	if err := keys.Save(w.paths.Owner, state); err != nil {
		t.Fatal(err)
	}
	return w
}

func entries[V any](pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

// newVerifier is the dual verifier of the build image, with a scratch directory that it accepts, which t.TempDir is not. Outside
// the image the test is skipped and inside it the test fails, so that a change to the container cannot drop these tests
// unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "approve-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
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

func request(t *testing.T, signer ssh.Signer, mutate func(*agentdoc.Request)) *ownerv1.AccessRequest {
	t.Helper()
	r := agentdoc.Request{
		Account: "deploy", Agent: "agent-m", Host: "s1", ID: reqID, Reason: reason, Tenant: tenant,
		TS: epochTS - 60, TTL: 600,
	}
	if mutate != nil {
		mutate(&r)
	}
	payload, err := canon.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, agentdoc.NamespaceRequest, payload)
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.AccessRequest{Request: &commonv1.Signed{Payload: payload, Sig: sig}, State: ownerv1.RequestState_REQUEST_STATE_PENDING}
}

func (w *world) approve(id, answer string, yes bool) error {
	w.t.Helper()
	w.admin.In = answerReader{strings.NewReader(answer), w.afterAnswer}
	return Approver{Admin: w.admin, Verifier: w.verifier, Yes: yes}.Approve(w.t.Context(), id)
}

func (w *world) journaled(id string) (signed bool, pending int) {
	w.t.Helper()
	j, err := approvaljournal.Open(filepath.Join(w.paths.Owner, localstate.ApprovalJournalFile), w.admin.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	return j.Signed(id), len(j.Pending(w.admin.Now()))
}

func (w *world) helperCalls() int {
	w.t.Helper()
	b, err := os.ReadFile(w.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return bytes.Count(b, []byte("\n"))
}

func (w *world) asked() []string {
	w.t.Helper()
	got, err := signertest.Signing(w.logPath)
	if err != nil {
		w.t.Fatal(err)
	}
	return got
}
