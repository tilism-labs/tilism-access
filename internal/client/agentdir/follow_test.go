package agentdir

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	testInvite  = "0123456789abcdef0123456789abcdef"
	testTenant  = "11111111-2222-4333-8444-555555555555"
	otherTenant = "99999999-2222-4333-8444-555555555555"
)

type policyServer struct {
	agentv1connect.UnimplementedAgentServiceHandler
	docs map[uint64]policydoc.Signed

	mu     sync.Mutex
	asked  []uint64
	tokens map[string]bool
	fail   func(version uint64) error
}

func (s *policyServer) GetPolicy(_ context.Context, req *agentv1.AgentServiceGetPolicyRequest) (*agentv1.AgentServiceGetPolicyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, req.GetVersion())
	if s.fail != nil {
		if err := s.fail(req.GetVersion()); err != nil {
			return nil, err
		}
	}
	d, ok := s.docs[req.GetVersion()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no such version")
	}
	return &agentv1.AgentServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: d.Doc, Sigs: d.Sigs}}, nil
}

func (s *policyServer) calls() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

func (s *policyServer) tokenKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.tokens))
}

func (s *policyServer) serve(t *testing.T) *svc.Service {
	t.Helper()
	server := wire.NewServer()
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), s)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, err := readauth.Parse(r.Header.Get(readauth.Header))
		if err != nil {
			http.Error(w, "no read token", http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		s.tokens[tok.Claims().Key] = true
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	service, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return service
}

type world struct {
	rig
	key    *keys.AgentKey
	server *policyServer
	now    time.Time
}

// privateScratch is in the build container's private scratch directory, because the verifier that Follow opens refuses one
// under the shared temporary directory. The test is skipped outside the container and fails inside it, so that a change to
// the container cannot drop it unnoticed.
func privateScratch(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	dir, err := os.MkdirTemp(parent, "agentdir-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // G304: dir is the directory MkdirTemp just made
	return dir
}

func newWorld(t *testing.T, versions uint64, edit func(d *policydoc.Doc)) *world {
	t.Helper()
	r := newRig(t)
	r.dir = privateScratch(t)
	key, err := Ensure(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	_, adminPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := ssh.NewSignerFromKey(adminPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, other := freshKey(t)
	w := &world{rig: r, key: key, now: time.Now(), server: &policyServer{docs: map[uint64]policydoc.Signed{}, tokens: map[string]bool{}}}
	var prev []byte
	for v := uint64(1); v <= versions; v++ {
		d := policydoc.Doc{
			Tenant: testTenant, Version: v, Expires: w.now.Add(24 * time.Hour).Unix(),
			AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(admin.PublicKey()), Label: "mac", Kind: "software"}),
			AdminThreshold: 1,
			Hosts:          mustEntries(t, policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}}),
			Agents: mustEntries(t,
				policydoc.Entry[policydoc.Agent]{Name: "a", Value: policydoc.Agent{Key: keyLine(other)}},
				policydoc.Entry[policydoc.Agent]{Name: "b", Value: policydoc.Agent{Key: keyLine(key.PublicKey())}}),
		}
		if prev != nil {
			d.Previous = policydoc.Hash(prev)
		}
		if edit != nil {
			edit(&d)
		}
		raw, err := policydoc.Encode(&d)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(admin, policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		w.server.docs[v], prev = policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}, raw
	}
	service := w.server.serve(t)
	rec := w.load(t)
	rec.Tenant, rec.Service = testTenant, &Service{URL: service.URL(), Pin: service.Pin().String()}
	rec.InviteID, rec.Anchor = testInvite, &Anchor{Version: 1, Hash: w.anchor(1).Hash}
	w.save(t, rec)
	return w
}

func mustEntries[V any](t *testing.T, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	t.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (w *world) anchor(v uint64) Anchor {
	return Anchor{Version: v, Hash: policydoc.Hash(w.server.docs[v].Doc)}
}

func (w *world) follow(t *testing.T, a Anchor) (policydoc.Parsed, error) {
	t.Helper()
	w.setAnchor(t, a)
	return Follow(t.Context(), w.dir, w.key.Read, w.now)
}

func (w *world) setAnchor(t *testing.T, a Anchor) {
	t.Helper()
	rec := w.load(t)
	rec.Anchor = &a
	w.saveUnchecked(t, rec)
}

func (w *world) saveUnchecked(t *testing.T, rec Record) {
	t.Helper()
	rec.Version = recordVersion
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := localstate.WriteFile(w.path(RecordFile), raw); err != nil {
		t.Fatal(err)
	}
}

func (w *world) hasHeadRecord(t *testing.T) bool {
	t.Helper()
	_, err := os.Lstat(w.path(HeadFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func (w *world) setTenant(t *testing.T, tenant string) {
	t.Helper()
	rec := w.load(t)
	rec.Tenant = tenant
	w.save(t, rec)
}

func TestTheAgentEnrolsOnlyOnTheDocumentItsTokenNamed(t *testing.T) {
	tests := []struct {
		name      string
		prepare   func(t *testing.T, w *world) Anchor
		asIs      bool
		noCalls   bool
		wantChain bool
	}{
		{name: "a served document that hashes otherwise", wantChain: true, prepare: func(_ *testing.T, w *world) Anchor {
			return Anchor{Version: 1, Hash: w.anchor(2).Hash}
		}},
		{name: "an empty hash", noCalls: true, prepare: func(*testing.T, *world) Anchor { return Anchor{Version: 1} }},
		{name: "a version of 0", noCalls: true, prepare: func(_ *testing.T, w *world) Anchor { return Anchor{Hash: w.anchor(1).Hash} }},
		{name: "a hash that is not 64 hex digits", noCalls: true, prepare: func(*testing.T, *world) Anchor {
			return Anchor{Version: 1, Hash: "sha256:abc"}
		}},
		{name: "a record that holds part of a join", noCalls: true, asIs: true, prepare: func(t *testing.T, w *world) Anchor {
			rec := w.load(t)
			rec.Service = nil
			w.saveUnchecked(t, rec)
			return Anchor{}
		}},
		{name: "a record that holds no join", noCalls: true, asIs: true, prepare: func(t *testing.T, w *world) Anchor {
			rec := w.load(t)
			rec.Tenant, rec.Service, rec.InviteID, rec.Anchor = "", nil, "", nil
			w.save(t, rec)
			return Anchor{}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, 2, nil)
			a := tc.prepare(t, w)
			follow := w.follow
			if tc.asIs {
				follow = func(*testing.T, Anchor) (policydoc.Parsed, error) {
					return Follow(t.Context(), w.dir, w.key.Read, w.now)
				}
			}
			_, err := follow(t, a)
			if err == nil {
				t.Fatal("Follow took an anchor that does not name the served document")
			}
			if tc.wantChain && !errors.Is(err, policydoc.ErrChain) {
				t.Errorf("a document that does not hash to the anchor gave %v, want %v (spec/policydoc.md, \"The rules of the key list\")", err, policydoc.ErrChain)
			}
			if calls := w.server.calls(); tc.noCalls && len(calls) != 0 {
				t.Errorf("the service was asked for versions %v before the anchor was checked", calls)
			}
			if w.hasHeadRecord(t) {
				t.Errorf("%s was written for an anchor that was refused", HeadFile)
			}
		})
	}
}

func TestTheAgentFollowsFromItsAnchorToTheHead(t *testing.T) {
	tests := []struct {
		name   string
		anchor uint64
		runs   int
	}{
		{name: "from the first version", anchor: 1, runs: 1},
		{name: "from a later version", anchor: 2, runs: 1},
		{name: "again from the record that the first run made", anchor: 1, runs: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, 3, nil)
			for range tc.runs {
				head, err := w.follow(t, w.anchor(tc.anchor))
				if err != nil {
					t.Fatalf("Follow: %v", err)
				}
				if got := head.Doc().Version; got != 3 {
					t.Fatalf("Follow ended on version %d, want 3", got)
				}
			}
			if calls := w.server.calls(); slices.ContainsFunc(calls, func(v uint64) bool { return v < tc.anchor }) {
				t.Errorf("the service was asked for versions %v, which includes one below the anchor %d", calls, tc.anchor)
			}
			if want := ssh.FingerprintSHA256(w.key.PublicKey()); !slices.Equal(w.server.tokenKeys(), []string{want}) {
				t.Errorf("the read tokens were signed by %v, want only the agent's key %s", w.server.tokenKeys(), want)
			}
		})
	}
}

func TestTheAgentRefusesATokenBehindItsRecord(t *testing.T) {
	w := newWorld(t, 3, nil)
	if _, err := w.follow(t, w.anchor(1)); err != nil {
		t.Fatalf("the first run: %v", err)
	}
	before := readBytes(t, w.path(HeadFile))
	if _, err := w.follow(t, w.anchor(2)); !errors.Is(err, policydoc.ErrChain) {
		t.Fatalf("a token behind the record's head gave %v, want %v", err, policydoc.ErrChain)
	}
	if after := readBytes(t, w.path(HeadFile)); !bytes.Equal(before, after) {
		t.Error("the record changed for a token that was refused")
	}
}

func TestTheAgentIsTheHeadsAgentThatHoldsItsKey(t *testing.T) {
	tests := []struct {
		name     string
		edit     func(d *policydoc.Doc)
		wantName string
		wantErr  error
	}{
		{name: "an agent that holds the key beside another that holds a different one", wantName: "b"},
		{name: "no agent holds the key", wantErr: ErrNotInHead, edit: func(d *policydoc.Doc) {
			d.Agents = mustEntries(t, policydoc.Entry[policydoc.Agent]{Name: "a", Value: policydoc.Agent{Key: d.Agents.At(0).Value.Key}})
		}},
		{name: "a policy with no agents", wantErr: ErrNotInHead, edit: func(d *policydoc.Doc) { d.Agents = policydoc.Entries[policydoc.Agent]{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, 1, tc.edit)
			head, err := w.follow(t, w.anchor(1))
			if err != nil {
				t.Fatalf("Follow: %v", err)
			}
			name, err := Self(head, w.key.PublicKey())
			if !errors.Is(err, tc.wantErr) || name != tc.wantName {
				t.Errorf("Self = %q, %v, want %q, %v", name, err, tc.wantName, tc.wantErr)
			}
		})
	}
}

func TestFollowKeepsTheReasonsForARefusalApart(t *testing.T) {
	sentinels := []error{coordinator.ErrNotAnAgentYet, coordinator.ErrAgentPolicyExpired, policydoc.ErrExpired}
	tests := []struct {
		name string
		edit func(d *policydoc.Doc)
		fail error
		want error
	}{
		{name: "a key that no agent of the policy holds", fail: connect.NewError(connect.CodeUnauthenticated, "no such agent"), want: coordinator.ErrNotAnAgentYet},
		{name: "a policy that the service holds as lapsed", fail: connect.NewError(connect.CodePermissionDenied, "Expired"), want: coordinator.ErrAgentPolicyExpired},
		{name: "a head that has expired", edit: func(d *policydoc.Doc) { d.Expires = time.Now().Add(-time.Hour).Unix() }, want: policydoc.ErrExpired},
		{name: "a service that fails", fail: connect.NewError(connect.CodeInternal, "boom")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, 1, tc.edit)
			if tc.fail != nil {
				w.server.fail = func(uint64) error { return tc.fail }
			}
			_, err := w.follow(t, w.anchor(1))
			if err == nil {
				t.Fatal("Follow gave no error")
			}
			for _, s := range sentinels {
				if got := errors.Is(err, s); got != errors.Is(tc.want, s) {
					t.Errorf("errors.Is(%v, %v) = %v", err, s, got)
				}
			}
		})
	}
}

func TestFollowRefusesAPolicyOfAnotherTenant(t *testing.T) {
	tests := []struct {
		name  string
		first bool
	}{
		{name: "the document that the token names"},
		{name: "the head of a record that another tenant's token made", first: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, 2, nil)
			if tc.first {
				if _, err := w.follow(t, w.anchor(1)); err != nil {
					t.Fatalf("the first run: %v", err)
				}
			}
			w.setTenant(t, otherTenant)
			if _, err := w.follow(t, w.anchor(1)); err == nil {
				t.Fatal("Follow took a policy of another tenant than agent.json names")
			}
			if !tc.first && w.hasHeadRecord(t) {
				t.Errorf("%s was written for a document of another tenant", HeadFile)
			}
		})
	}
}

func TestFollowStopsAtItsCallCapAndGoesOnFromWhatItSaved(t *testing.T) {
	const versions = policydoc.MaxWalk + 1
	w := newWorld(t, versions, nil)
	if _, err := follow(t.Context(), w.dir, w.key.Read, w.now, 1); err == nil {
		t.Fatal("a run capped at 1 call went on after its first call, which the follower ended at its own cap of versions")
	}
	before := len(w.server.calls())
	head, err := follow(t.Context(), w.dir, w.key.Read, w.now, 1)
	if err != nil {
		t.Fatalf("the run after it: %v", err)
	}
	if got := head.Doc().Version; got != versions {
		t.Errorf("the run after the capped one ended on version %d, want %d", got, versions)
	}
	if again := w.server.calls()[before:]; slices.ContainsFunc(again, func(v uint64) bool { return v < versions }) {
		t.Errorf("the run after the capped one asked for versions %v, so it did not go on from the version that was saved", again)
	}
}
