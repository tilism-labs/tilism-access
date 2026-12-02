//go:build unix

package syncd

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	spoolwire "github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Fixtures live in a trusted root because rootowned refuses /tmp.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		fmt.Fprintln(os.Stderr, "syncd tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const build = "v1-test"

var testTiming = timing{gap: 150 * time.Millisecond, backoff: 50 * time.Millisecond, maxBackoff: 200 * time.Millisecond,
	call: 10 * time.Second, applyWait: 10 * time.Second, applyPoll: 10 * time.Millisecond, poll: 20 * time.Millisecond,
	resend: resendAfter, joinPoll: 20 * time.Millisecond, joinWatch: 60 * time.Second, codeLife: 900 * time.Second,
	pendingLife: 1200 * time.Second}

type fixture struct {
	t            *testing.T
	base         string
	l            spool.Layout
	apply        *spool.Spool
	seq          int64
	timing       timing
	roundStarted func(time.Time)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, base: t.TempDir(), l: spool.Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()}, timing: testTiming}
	chmod(t, f.base, spool.BaseMode)
	for name, mode := range map[string]uint32{"inbox": spool.InboxMode, "outbox": spool.OutboxMode, "state": spool.StateMode, "sync": 0o700} {
		if err := os.Mkdir(f.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
		chmod(t, f.path(name), mode)
	}
	a, err := spool.Open(f.base, f.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	f.apply = a
	return f
}

func chmod(t *testing.T, p string, mode uint32) {
	t.Helper()
	if err := unix.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) path(rel ...string) string {
	return filepath.Join(append([]string{f.base}, rel...)...)
}

func (f *fixture) config() Config {
	return Config{Base: f.base, Layout: f.l, Build: build, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func (f *fixture) start() (*syncd, *watch) {
	f.t.Helper()
	s, w, err := start(f.config(), f.timing)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { s.stop(w) })
	return s, w
}

func (f *fixture) loop() {
	f.t.Helper()
	s, w := f.start()
	s.roundStarted = f.roundStarted
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.loop(ctx, w)
	}()
	f.t.Cleanup(func() {
		cancel()
		<-done
	})
}

const testTenant = "00000000-0000-4000-8000-000000000001"

func (f *fixture) point(c *coordinator) {
	f.t.Helper()
	if err := f.apply.WriteSyncConfig(spool.SyncConfig{CoordinatorURL: c.url, CoordinatorPin: c.pin, Server: "s1", Tenant: testTenant}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) drainAlways() {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
			_, _ = f.apply.Drain(build)
			_, _ = f.apply.DrainRequests(build)
		}
	}()
	f.t.Cleanup(func() {
		close(done)
		<-stopped
	})
}

func (f *fixture) report(hash string) string {
	f.t.Helper()
	nonce, err := spool.NewNonce()
	if err != nil {
		f.t.Fatal(err)
	}
	f.seq++
	r := hostreport.AppliedReport{Build: build, FetcherKey: testKeyLine, Host: "s1", Nonce: nonce,
		Records: "sha256:" + strings.Repeat("0", 64), TS: uint64(1_900_000_000 + f.seq), TimeMark: 1_900_000_000} //nolint:gosec // G115: a small count
	if hash != "" {
		r.Hash, r.Version = hash, 1
	}
	payload, err := canon.Encode(&r)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.apply.WriteApplied(f.seal(payload), nonce, int64(r.TS)); err != nil { //nolint:gosec // G115: as above
		f.t.Fatal(err)
	}
	return nonce
}

func (f *fixture) pendingRecord(object string) {
	f.t.Helper()
	if err := f.apply.WriteRecord(spoolwire.Envelope{Build: build, Kind: spoolwire.KindRevocation, Object: []byte(object), Sigs: [][]byte{[]byte("sig")}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) release() {
	f.t.Helper()
	if err := f.apply.ReleaseRecords(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) record(object string) {
	f.t.Helper()
	f.pendingRecord(object)
	f.release()
}

func (f *fixture) login(seq uint64) {
	f.t.Helper()
	if err := f.apply.WriteLogins(seq, f.seal(fmt.Appendf(nil, "login %d", seq))); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) seal(payload []byte) []byte {
	f.t.Helper()
	raw, err := spoolwire.EncodeSealed(spoolwire.Sealed{Payload: payload, Sig: []byte("host signature")})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *fixture) drain() spool.Result {
	f.t.Helper()
	r, err := f.apply.Drain(build)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

var testKeyLine = func() string {
	seed := sha256.Sum256([]byte("syncd test fetcher key"))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}()

type coordinator struct {
	hostsyncv1connect.UnimplementedHostSyncServiceHandler
	url, pin string

	mu          sync.Mutex
	fetches     []*hostsyncv1.FetchRequest
	starts      []time.Time
	posts       []string
	keys        []ed25519.PublicKey
	tenants     []string
	fetch       func(ctx context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error)
	post        func(what string) error
	verdicts    func(what string) []hostsyncv1.RecordVerdict
	policies    []*hostsyncv1.HostSyncServiceGetPolicyRequest
	getPolicy   func(ctx context.Context, req *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error)
	listings    []*hostsyncv1.HostSyncServiceListPendingRequest
	listPending func(ctx context.Context, req *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error)
	approve     func(ctx context.Context, req *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error)
	garble      bool
}

var errUndecodable = errors.New("answer with bytes that do not decode")

type garbler struct {
	http.ResponseWriter
	c       *coordinator
	decided bool
	on      bool
}

func (g *garbler) decide() {
	if !g.decided {
		g.c.mu.Lock()
		g.on, g.c.garble, g.decided = g.c.garble, false, true
		g.c.mu.Unlock()
	}
}

func (g *garbler) WriteHeader(code int) {
	if g.decide(); g.on {
		g.Header().Del("Content-Length")
		code = http.StatusOK
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *garbler) Write(b []byte) (int, error) {
	if g.decide(); g.on {
		_, err := g.ResponseWriter.Write([]byte("{"))
		return len(b), err
	}
	return g.ResponseWriter.Write(b)
}

func (g *garbler) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func newCoordinator(t *testing.T) *coordinator {
	t.Helper()
	c := &coordinator{fetch: func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		return &hostsyncv1.FetchResponse{}, nil
	}}
	srv := wire.NewServer()
	hostsyncv1connect.RegisterHostSyncServiceHandler(srv.Connect(), c)
	h, err := wire.Handler(srv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.tenants = append(c.tenants, r.Header.Get(tenantHeader))
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			if k, err := svc.ClientKey(r.TLS.PeerCertificates[0]); err == nil {
				c.keys = append(c.keys, k)
			}
		}
		c.mu.Unlock()
		h.ServeHTTP(&garbler{ResponseWriter: w, c: c}, r)
	}))
	ts.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	c.url, c.pin = ts.URL, svc.LeafPin(ts.Certificate().Raw).String()
	return c
}

func (c *coordinator) Fetch(ctx context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
	c.mu.Lock()
	c.fetches = append(c.fetches, proto.Clone(req).(*hostsyncv1.FetchRequest)) //nolint:forcetypeassert // Clone keeps the type
	c.starts = append(c.starts, time.Now())
	answer := c.fetch
	c.mu.Unlock()
	return answer(ctx, req)
}

func (c *coordinator) GetPolicy(ctx context.Context, req *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
	c.mu.Lock()
	c.policies = append(c.policies, proto.Clone(req).(*hostsyncv1.HostSyncServiceGetPolicyRequest)) //nolint:forcetypeassert // Clone keeps the type
	answer := c.getPolicy
	c.mu.Unlock()
	if answer == nil {
		return nil, failWith(connect.CodeUnimplemented)
	}
	return answer(ctx, req)
}

func (c *coordinator) policyRequests() []*hostsyncv1.HostSyncServiceGetPolicyRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*hostsyncv1.HostSyncServiceGetPolicyRequest(nil), c.policies...)
}

func (c *coordinator) ListPending(ctx context.Context, req *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
	c.mu.Lock()
	c.listings = append(c.listings, proto.Clone(req).(*hostsyncv1.HostSyncServiceListPendingRequest)) //nolint:forcetypeassert // Clone keeps the type
	answer := c.listPending
	c.mu.Unlock()
	if answer == nil {
		return &hostsyncv1.HostSyncServiceListPendingResponse{}, nil
	}
	return answer(ctx, req)
}

func (c *coordinator) Approve(ctx context.Context, req *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error) {
	c.mu.Lock()
	answer := c.approve
	c.mu.Unlock()
	if err := c.posted("approval " + req.GetId()); err != nil {
		return nil, err
	}
	if answer == nil {
		return &hostsyncv1.HostSyncServiceApproveResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
	}
	return answer(ctx, req)
}

func (c *coordinator) listingRequests() []*hostsyncv1.HostSyncServiceListPendingRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*hostsyncv1.HostSyncServiceListPendingRequest(nil), c.listings...)
}

func (c *coordinator) approvals() int {
	_, _, posts := c.seen()
	return len(slices.DeleteFunc(posts, func(p string) bool { return !strings.HasPrefix(p, "approval ") }))
}

func (c *coordinator) Report(_ context.Context, req *hostsyncv1.ReportRequest) (*hostsyncv1.ReportResponse, error) {
	return &hostsyncv1.ReportResponse{}, c.posted("applied")
}

func (c *coordinator) PostLogins(_ context.Context, req *hostsyncv1.PostLoginsRequest) (*hostsyncv1.PostLoginsResponse, error) {
	return &hostsyncv1.PostLoginsResponse{}, c.posted(string(req.GetReport().GetPayload()))
}

func (c *coordinator) PostRecords(_ context.Context, req *hostsyncv1.PostRecordsRequest) (*hostsyncv1.PostRecordsResponse, error) {
	entries := req.GetEntries()
	if len(entries) != 1 {
		return nil, failWith(connect.CodeInvalidArgument)
	}
	what := "record " + string(entries[0].GetObject())
	if err := c.posted(what); err != nil {
		return nil, err
	}
	c.mu.Lock()
	script := c.verdicts
	c.mu.Unlock()
	if script != nil {
		if v := script(what); v != nil {
			return &hostsyncv1.PostRecordsResponse{Verdicts: v}, nil
		}
	}
	return &hostsyncv1.PostRecordsResponse{Verdicts: []hostsyncv1.RecordVerdict{hostsyncv1.RecordVerdict_RECORD_VERDICT_STORED}}, nil
}

func (c *coordinator) posted(what string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.posts = append(c.posts, what)
	if c.post == nil {
		return nil
	}
	err := c.post(what)
	if errors.Is(err, errUndecodable) {
		c.garble = true
		return nil
	}
	return err
}

func (c *coordinator) seen() (fetches []*hostsyncv1.FetchRequest, starts []time.Time, posts []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*hostsyncv1.FetchRequest(nil), c.fetches...), append([]time.Time(nil), c.starts...), append([]string(nil), c.posts...)
}

func (c *coordinator) waitFetches(t *testing.T, n int) []*hostsyncv1.FetchRequest {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if f, _, _ := c.seen(); len(f) >= n {
			return f
		}
		if time.Now().After(deadline) {
			t.Fatalf("the coordinator had fewer than %d Fetch calls in 5 s", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func proofAnswer(p string) *hostsyncv1.FetchResponse {
	return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Proof{Proof: &hostsyncv1.Proof{Proof: []byte(p), Sig: []byte("sig of " + p)}}}
}

func failWith(code connect.Code) error { return connect.NewError(code, "scripted") }
