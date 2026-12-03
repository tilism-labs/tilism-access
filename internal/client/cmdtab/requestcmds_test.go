package cmdtab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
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

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/agentdir"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const (
	rqTenant = "123e4567-e89b-42d3-a456-426614174000"
	rqAgent  = "bot"
)

var rqNow = time.Unix(1_800_000_000, 0)

type rqOptions struct {
	record       func(*agentdir.Record)
	agentJSON    string
	otherHeadKey bool
	noKey        bool
}

type rqRig struct {
	t            *testing.T
	paths        localstate.Paths
	store        *secretstoretest.Fake
	admin        keys.Admin
	fake         *agenttest.Fake
	chain        *agenttest.Chain
	opensAtSetup int
	clock        atomic.Int64
	holders      int
	prompt       func()
}

func (r *rqRig) now() time.Time { return time.Unix(r.clock.Load(), 0) }

type promptingStores struct {
	*secretstoretest.Fake
	prompt func()
}

func (p promptingStores) Detect(ctx context.Context) (secretstore.Store, error) {
	s, err := p.Fake.Detect(ctx)
	return promptingStore{s, p.prompt}, err
}

func (p promptingStores) ByName(name string) (secretstore.Store, error) {
	s, err := p.Fake.ByName(name)
	return promptingStore{s, p.prompt}, err
}

type promptingStore struct {
	secretstore.Store
	prompt func()
}

func (s promptingStore) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	s.prompt()
	return s.Store.Open(ctx, sealed)
}

func newRqRig(t *testing.T, o rqOptions) *rqRig {
	t.Helper()
	root := sshsigtest.ScratchDir(t)
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" || k == "HOME" {
			return root
		}
		return ""
	}
	paths, err := localstate.Resolve(getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.Agent, 0o700); err != nil {
		t.Fatal(err)
	}
	r := &rqRig{t: t, paths: paths, store: secretstoretest.New(t, "fake-store"), admin: keys.New(getenv)}
	r.clock.Store(rqNow.Unix())
	r.prompt = func() {}
	r.admin.Stores, r.admin.Now = promptingStores{r.store, func() { r.prompt() }}, r.now
	r.admin.StartLoginAgent = keystest.ServeLoginHolder(t, &r.holders)

	headKey := ssh.PublicKey(nil)
	if !o.noKey {
		key, err := agentdir.Ensure(t.Context(), r.admin, paths.Agent)
		if err != nil {
			t.Fatal(err)
		}
		headKey = key.PublicKey()
	}
	if o.noKey || o.otherHeadKey {
		headKey = agenttest.NewKey(t).Public()
	}
	r.chain = agenttest.NewChain(t, policydoc.Doc{
		Tenant: rqTenant, Expires: rqNow.Add(24 * time.Hour).Unix(),
		Hosts:  rqEntries(t, policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "ops@web1.example.test"}}),
		Agents: rqEntries(t, policydoc.Entry[policydoc.Agent]{Name: rqAgent, Value: policydoc.Agent{Key: agenttest.Line(headKey)}}),
		Grants: policydoc.NewList(policydoc.Grant{Who: rqAgent, As: "deploy", On: "web1", Approval: "required", Max: 3600}),
	})
	r.fake = agenttest.New(t, agenttest.Config{Tenant: rqTenant, Agent: rqAgent, Key: headKey, Now: r.now, Verifier: agenttest.NewVerifier(t)})
	r.fake.ServePolicies(r.chain.Versions())

	rec, err := agentdir.Load(paths.Agent)
	if err != nil {
		t.Fatal(err)
	}
	version, hash := r.chain.Anchor()
	rec.Name, rec.Tenant, rec.InviteID = rqAgent, rqTenant, strings.Repeat("0f", 16)
	rec.Service = &agentdir.Service{URL: r.fake.Service().URL(), Pin: r.fake.Service().Pin().String()}
	rec.Anchor = &agentdir.Anchor{Version: version, Hash: hash}
	if o.record != nil {
		o.record(&rec)
	}
	if err := agentdir.Save(paths.Agent, rec); err != nil {
		t.Fatal(err)
	}
	if o.agentJSON != "" {
		if err := localstate.WriteFile(filepath.Join(paths.Agent, agentdir.RecordFile), []byte(o.agentJSON)); err != nil {
			t.Fatal(err)
		}
	}
	r.opensAtSetup = r.store.Opens()
	return r
}

func rqEntries[V any](t *testing.T, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	t.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (r *rqRig) run(args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	return r.runCommand("request", args...)
}

func (r *rqRig) wait(args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	return r.runCommand("wait", args...)
}

func (r *rqRig) runCommand(name string, args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	var out, errOut bytes.Buffer
	env := Env{Admin: r.admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code = Dispatch(r.t.Context(), Commands(), env, slices.Concat([]string{name}, args))
	return code, out.String(), errOut.String()
}

func (r *rqRig) kept() []string {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.paths.Agent, "requests"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, strings.TrimSuffix(e.Name(), ".json"))
	}
	return ids
}

func (r *rqRig) seed(n int, ago time.Duration) {
	r.t.Helper()
	id := fmt.Sprintf("%032x", n)
	raw, err := canon.Encode(&agentdoc.Request{
		Account: "root", Agent: rqAgent, Host: "web1", ID: id, Reason: "seeded", Tenant: rqTenant, TS: uint64(rqNow.Add(-ago).Unix()), TTL: 900, //nolint:gosec // G115: a test clock after 1970
	})
	if err != nil {
		r.t.Fatal(err)
	}
	err = agentdir.KeepRequest(r.paths.Agent, id, rqNow, func() (agentdir.KeptRequest, error) {
		return agentdir.KeptRequest{Payload: raw, Sig: []byte("sig")}, nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rqRig) opened() int { return r.store.Opens() - r.opensAtSetup }

func TestRequestKeepsItsSignedRequestBeforeItSends(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	r.fake.ResetConnections(true)
	code, stdout, stderr := r.run("root@web1", "15m", "the nightly migration")
	ids := r.kept()
	if code != ExitFailed || stdout != "" || len(ids) != 1 {
		t.Fatalf("request = %d, stdout %q, %d records kept, want 1, nothing, 1\nstderr: %s", code, stdout, len(ids), stderr)
	}
	if want := "tilism wait r-" + ids[0]; !strings.Contains(stderr, want) {
		t.Errorf("stderr %q does not name %q", stderr, want)
	}
	kept, err := agentdir.LoadRequest(r.paths.Agent, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	calls := r.fake.Calls()
	if len(calls) == 0 {
		t.Fatal("the service read no request")
	}
	for i, c := range calls {
		var body struct{ Request struct{ Payload, Sig []byte } }
		if err := json.Unmarshal(c.Body, &body); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body.Request.Payload, kept.Payload) || !bytes.Equal(body.Request.Sig, kept.Sig) {
			t.Errorf("the service read other bytes in call %d than the record holds", i)
		}
	}
}

func TestNoUploadOfTheAgentHoldsItsPrivateKey(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	if code, _, stderr := r.run("root@web1", "15m", "the nightly migration"); code != ExitWaiting {
		t.Fatalf("request = %d, want %d\nstderr: %s", code, ExitWaiting, stderr)
	}
	bodies := r.fake.Bodies()
	if len(bodies) == 0 {
		t.Fatal("the service read no request")
	}
	agenttest.AssertNoSecret(t, bodies, r.store.Plain())
}

func TestRequestRefusesWhatTheRequestFormatRefuses(t *testing.T) {
	longReason := strings.Repeat("a", 501)
	tests := []struct {
		name string
		args []string
		says string
	}{
		{"2 arguments", []string{"root@web1", "15m"}, "request takes"},
		{"a principal with no @", []string{"rootweb1", "15m", "why"}, "is not ACCOUNT@HOST"},
		{"a lifetime of 59 seconds", []string{"root@web1", "59s", "why"}, "ttl_s"},
		{"a lifetime of 86401 seconds", []string{"root@web1", "86401s", "why"}, "ttl_s"},
		{"a lifetime of 0", []string{"root@web1", "0s", "why"}, "ttl_s"},
		{"a lifetime in 2 units", []string{"root@web1", "1h30m", "why"}, "write 90m"},
		{"a lifetime with no unit", []string{"root@web1", "90", "why"}, "is not a duration"},
		{"an empty reason", []string{"root@web1", "15m", ""}, "reason"},
		{"a reason of 501 bytes", []string{"root@web1", "15m", longReason}, "reason"},
		{"an account with a capital", []string{"Root@web1", "15m", "why"}, "account"},
		{"a host with a capital", []string{"root@Web1", "15m", "why"}, "host"},
	}
	r := newRqRig(t, rqOptions{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := r.run(tc.args...)
			if code != ExitUsage || stdout != "" || !strings.Contains(stderr, tc.says) || strings.Contains(stderr, longReason[:50]) {
				t.Errorf("request %q = %d, stdout %q, stderr %q, want a usage error that says %q and not the reason", tc.args, code, stdout, stderr, tc.says)
			}
		})
	}
	if calls, kept, opens := len(r.fake.Calls()), len(r.kept()), r.opened(); calls != 0 || kept != 0 || opens != 0 {
		t.Errorf("the refusals made %d calls, kept %d requests and opened the key %d times, want none", calls, kept, opens)
	}
}

func TestARequestVerifiesAsTheAgentsInItsNamespace(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	code, stdout, stderr := r.run("root@web1", "15m", "the nightly migration")
	created := r.fake.Created()
	if code != ExitWaiting || len(created) != 1 {
		t.Fatalf("request = %d with %d requests verified, want %d and 1\nstderr: %s", code, len(created), ExitWaiting, stderr)
	}
	got := created[0]
	if want := (agentdoc.Request{Account: "root", Agent: rqAgent, Host: "web1", ID: got.ID, Reason: "the nightly migration",
		Tenant: rqTenant, TS: uint64(rqNow.Unix()), TTL: 900}); got != want { //nolint:gosec // G115: a test clock after 1970
		t.Errorf("the service read %+v, want %+v", got, want)
	}
	if stdout != "r-"+got.ID+"\n" {
		t.Errorf("stdout = %q, want the request's ID", stdout)
	}
	if calls := r.fake.Calls(); len(calls) != 1 || calls[0].Header != readauth.CallHeader || len(r.fake.Rejected()) != 0 {
		t.Errorf("the calls were %+v with %v refused, want 1 under a call token", calls, r.fake.Rejected())
	}
}

func TestRequestExitCodes(t *testing.T) {
	refused := func(why ownerv1.Refusal) func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
			return &agentv1.CreateRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
		}
	}
	answers := func(verdict ownerv1.UploadVerdict, id string) func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return func(req *agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
			doc, err := agentdoc.DecodeRequest(req.GetRequest().GetPayload())
			if err != nil {
				return nil, err
			}
			if id == "" {
				id = doc.ID
			}
			state := ownerv1.RequestState_REQUEST_STATE_PENDING
			return &agentv1.CreateRequestResponse{Verdict: verdict, Id: &id, State: &state}, nil
		}
	}
	denied := func(name string) func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
			return nil, connect.NewError(connect.CodePermissionDenied, name)
		}
	}
	tests := []struct {
		name   string
		opts   rqOptions
		setup  func(t *testing.T, r *rqRig)
		code   int
		stdout bool
		says   string
	}{
		{"stored", rqOptions{}, nil, ExitWaiting, true, "tilism approve r-"},
		{"a duplicate", rqOptions{}, func(_ *testing.T, r *rqRig) {
			r.fake.OnCreate(answers(ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, ""))
		}, ExitWaiting, true, "Then run tilism wait r-"},
		{"the queue is full", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.OnCreate(refused(ownerv1.Refusal_REFUSAL_CAP)) },
			ExitFailed, false, "has 10 of your requests waiting"},
		{"the clock is wrong", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.OnCreate(refused(ownerv1.Refusal_REFUSAL_WINDOW)) },
			ExitFailed, false, "clock is wrong"},
		{"another tenant or agent", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.OnCreate(refused(ownerv1.Refusal_REFUSAL_SCOPE)) },
			ExitFailed, false, "another tenant or agent"},
		{"another refusal", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.OnCreate(refused(ownerv1.Refusal_REFUSAL_INVALID)) },
			ExitFailed, false, "REFUSAL_INVALID"},
		{"a key that no agent of the head holds", rqOptions{otherHeadKey: true}, nil, ExitFailed, false, "isn't approved yet, or it was revoked"},
		{"a head that has lapsed", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.OnCreate(denied("Expired")) },
			ExitFailed, false, "policy has expired"},
		{"no answer", rqOptions{}, func(_ *testing.T, r *rqRig) { r.fake.ResetConnections(true) },
			ExitFailed, false, "signed and kept on this machine, but it was not sent"},
		{"an answer for another request", rqOptions{}, func(_ *testing.T, r *rqRig) {
			r.fake.OnCreate(answers(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, strings.Repeat("0", 32)))
		}, ExitFailed, false, "answered for another request"},
		{"the lock is held", rqOptions{}, func(t *testing.T, r *rqRig) {
			ml, err := localstate.LockMode(r.paths)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ml.Release() })
		}, ExitBusy, false, localstate.ErrBusy.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRqRig(t, tc.opts)
			if tc.setup != nil {
				tc.setup(t, r)
			}
			code, stdout, stderr := r.run("root@web1", "15m", "the nightly migration")
			ids := r.kept()
			wantOut := ""
			if tc.stdout && len(ids) == 1 {
				wantOut = "r-" + ids[0] + "\n"
			}
			if code != tc.code || stdout != wantOut || (tc.stdout && wantOut == "") || !strings.Contains(stderr, tc.says) {
				t.Errorf("request = %d, stdout %q (want %q), stderr %q, want exit %d and a line that says %q", code, stdout, wantOut, stderr, tc.code, tc.says)
			}
		})
	}
}

func TestRequestKeepsAtMost32RecentRequests(t *testing.T) {
	t.Run("32 requests of the last 15 minutes refuse a 33rd", func(t *testing.T) {
		r := newRqRig(t, rqOptions{})
		for i := range agentdir.MaxKept {
			r.seed(i+1, time.Duration(i)*20*time.Second)
		}
		code, stdout, stderr := r.run("root@web1", "15m", "the nightly migration")
		if code != ExitFailed || stdout != "" || !strings.Contains(stderr, "already keeps 32 requests") ||
			len(r.fake.Calls()) != 0 || r.opened() != 0 || len(r.kept()) != agentdir.MaxKept {
			t.Errorf("request = %d, stdout %q, stderr %q, %d calls, %d key opens, %d kept", code, stdout, stderr, len(r.fake.Calls()), r.opened(), len(r.kept()))
		}
	})
	t.Run("a request of 931 seconds ago is pruned", func(t *testing.T) {
		r := newRqRig(t, rqOptions{})
		for i := range agentdir.MaxKept - 1 {
			r.seed(i+1, time.Duration(i)*20*time.Second)
		}
		r.seed(agentdir.MaxKept, 931*time.Second)
		code, _, stderr := r.run("root@web1", "15m", "the nightly migration")
		if code != ExitWaiting || len(r.kept()) != agentdir.MaxKept {
			t.Errorf("request = %d, %d kept, want %d and %d\nstderr: %s", code, len(r.kept()), ExitWaiting, agentdir.MaxKept, stderr)
		}
	})
}

func TestRequestNeedsASetUpAgent(t *testing.T) {
	tests := []struct {
		name string
		opts rqOptions
		says string
	}{
		{"no agent name", rqOptions{record: func(r *agentdir.Record) { r.Name = "" }}, "isn't set up yet"},
		{"no join", rqOptions{record: func(r *agentdir.Record) {
			r.Name, r.Tenant, r.Service, r.InviteID, r.Anchor = "", "", nil, "", nil
		}}, "isn't set up yet"},
		{"half a join", rqOptions{agentJSON: `{"version":1,"name":"` + rqAgent + `","tenant":"` + rqTenant + `"}`}, "part of a join"},
		{"no key", rqOptions{noKey: true}, "no agent key yet"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRqRig(t, tc.opts)
			code, stdout, stderr := r.run("root@web1", "15m", "the nightly migration")
			if code != ExitFailed || stdout != "" || !strings.Contains(stderr, tc.says) ||
				len(r.fake.Calls()) != 0 || len(r.kept()) != 0 || r.opened() != 0 {
				t.Errorf("request = %d, stdout %q, stderr %q, %d calls, %d kept, %d key opens, want exit 1 that says %q and nothing done",
					code, stdout, stderr, len(r.fake.Calls()), len(r.kept()), r.opened(), tc.says)
			}
		})
	}
}

func TestNoLockIsHeldAcrossTheSend(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	busy := make(chan error, 1)
	r.fake.OnCreate(func(req *agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		ml, err := localstate.LockMode(r.paths)
		if err == nil {
			var al *localstate.AgentLock
			if al, err = ml.LockAgent(r.paths); err == nil {
				_ = al.Release()
			}
			_ = ml.Release()
		}
		busy <- err
		return nil, connect.NewError(connect.CodeUnavailable, "stop here")
	})
	r.run("root@web1", "15m", "the nightly migration")
	select {
	case err := <-busy:
		if err != nil {
			t.Errorf("a lock was held while the request was sent: %v", err)
		}
	default:
		t.Error("the service was never called")
	}
}

func rqRefused(why ownerv1.Refusal) func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
	return func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return &agentv1.CreateRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
}

func TestRequestKeepsNothingThatWasRefused(t *testing.T) {
	denied := func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, "Expired")
	}
	tests := []struct {
		name  string
		opts  rqOptions
		setup func(r *rqRig)
		kept  int
	}{
		{"a full queue", rqOptions{}, func(r *rqRig) { r.fake.OnCreate(rqRefused(ownerv1.Refusal_REFUSAL_CAP)) }, 0},
		{"a clock that is wrong", rqOptions{}, func(r *rqRig) { r.fake.OnCreate(rqRefused(ownerv1.Refusal_REFUSAL_WINDOW)) }, 0},
		{"another refusal", rqOptions{}, func(r *rqRig) { r.fake.OnCreate(rqRefused(ownerv1.Refusal_REFUSAL_INVALID)) }, 0},
		{"a key that no agent of the head holds", rqOptions{otherHeadKey: true}, func(*rqRig) {}, 0},
		{"a head that has lapsed", rqOptions{}, func(r *rqRig) { r.fake.OnCreate(denied) }, 0},
		{"no answer", rqOptions{}, func(r *rqRig) { r.fake.ResetConnections(true) }, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRqRig(t, tc.opts)
			tc.setup(r)
			for range 3 {
				if code, _, stderr := r.run("root@web1", "15m", "the nightly migration"); code != ExitFailed {
					t.Fatalf("request = %d, want %d\nstderr: %s", code, ExitFailed, stderr)
				}
			}
			if got := len(r.kept()); got != tc.kept*3 {
				t.Errorf("3 tries left %d kept requests, want %d", got, tc.kept*3)
			}
		})
	}
}

func TestRequestTakesItsTimestampAfterThePassphrase(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	r.prompt = func() { r.clock.Add(400) }
	if code, _, stderr := r.run("root@web1", "15m", "the nightly migration"); code != ExitWaiting {
		t.Fatalf("request = %d, want %d\nstderr: %s", code, ExitWaiting, stderr)
	}
	created := r.fake.Created()
	if len(created) != 1 || created[0].TS != uint64(r.now().Unix()) { //nolint:gosec // G115: a test clock after 1970
		t.Errorf("the service read %+v, want the ts %d, which is the clock after the prompt", created, r.now().Unix())
	}
}

func (r *rqRig) asked(account string) string {
	r.t.Helper()
	code, stdout, stderr := r.run(account+"@web1", "1h", "the nightly migration")
	if code != ExitWaiting {
		r.t.Fatalf("request = %d, want %d\nstderr: %s", code, ExitWaiting, stderr)
	}
	return strings.TrimSpace(stdout)
}

func (r *rqRig) decide(id string, state ownerv1.RequestState, cert *ssh.Certificate, note string) {
	r.t.Helper()
	kept, err := agentdir.LoadRequest(r.paths.Agent, strings.TrimPrefix(id, "r-"))
	if err != nil {
		r.t.Fatal(err)
	}
	answer := &ownerv1.AccessRequest{Request: &commonv1.Signed{Payload: kept.Payload, Sig: kept.Sig}, State: state}
	switch {
	case cert != nil:
		answer.Approval = &ownerv1.AccessRequest_Cert{Cert: cert.Marshal()}
	case note != "":
		answer.Approval = &ownerv1.AccessRequest_DeniedNote{DeniedNote: note}
	}
	var calls atomic.Int32
	r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
		if calls.Add(1) > 20 {
			return nil, connect.NewError(connect.CodeInternal, "too many holds")
		}
		return &agentv1.WaitRequestResponse{Request: answer}, nil
	})
}

func (r *rqRig) approvedBy(signer agenttest.Key, ago time.Duration) *ssh.Certificate {
	r.t.Helper()
	created := r.fake.Created()
	if len(created) == 0 {
		r.t.Fatal("the service stored no request")
	}
	return r.chain.Cert(r.t, signer, created[len(created)-1], r.now().Add(-ago))
}

func (r *rqRig) waitCalls() int {
	n := 0
	for _, c := range r.fake.Calls() {
		if strings.HasSuffix(c.Procedure, "/WaitRequest") {
			n++
		}
	}
	return n
}

func (r *rqRig) approvedFiles() []string {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.paths.Agent, "approved"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWaitExitCodes(t *testing.T) {
	const note = `no, "not" tonight \ ok`
	approved := ownerv1.RequestState_REQUEST_STATE_APPROVED
	tests := []struct {
		name  string
		setup func(t *testing.T, r *rqRig, id string)
		code  int
		out   string
		err   string
		files int
	}{
		{"approved", func(_ *testing.T, r *rqRig, id string) { r.decide(id, approved, r.approvedBy(r.chain.Admin, 0), "") },
			ExitDone, "Approved: ssh deploy@web1 works until " + time.Date(2027, 1, 15, 9, 0, 0, 0, time.UTC).Local().Format("2006-01-02 "), "", 1},
		{"a certificate of a key that the policy does not hold", func(t *testing.T, r *rqRig, id string) {
			r.decide(id, approved, r.approvedBy(agenttest.NewKey(t), 0), "")
		}, ExitFailed, "", "was approved, but its certificate was not kept", 0},
		{"a certificate that is no certificate", func(t *testing.T, r *rqRig, id string) {
			kept, err := agentdir.LoadRequest(r.paths.Agent, strings.TrimPrefix(id, "r-"))
			if err != nil {
				t.Fatal(err)
			}
			r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				return &agentv1.WaitRequestResponse{Request: &ownerv1.AccessRequest{
					Request:  &commonv1.Signed{Payload: kept.Payload, Sig: kept.Sig},
					State:    approved,
					Approval: &ownerv1.AccessRequest_Cert{Cert: r.chain.Admin.Public().Marshal()},
				}}, nil
			})
		}, ExitFailed, "", "was approved, but its certificate was not kept", 0},
		{"a certificate issued 16 minutes ago", func(_ *testing.T, r *rqRig, id string) {
			r.decide(id, approved, r.approvedBy(r.chain.Admin, 16*time.Minute), "")
		}, ExitExpired, "", "more than 15 minutes ago", 0},
		{"pending at the deadline", func(_ *testing.T, r *rqRig, id string) {
			r.decide(id, ownerv1.RequestState_REQUEST_STATE_PENDING, nil, "")
		}, ExitWaiting, "", "hasn't decided yet", 0},
		{"denied", func(_ *testing.T, r *rqRig, id string) {
			r.decide(id, ownerv1.RequestState_REQUEST_STATE_DENIED, nil, note)
		}, ExitDenied, "Your owner denied r-", "", 0},
		{"expired", func(_ *testing.T, r *rqRig, id string) {
			r.decide(id, ownerv1.RequestState_REQUEST_STATE_EXPIRED, nil, "")
		}, ExitExpired, "", "expired without an answer after 15 minutes", 0},
		{"never sent", func(_ *testing.T, r *rqRig, _ string) {
			r.fake.OnCreate(rqRefused(ownerv1.Refusal_REFUSAL_WINDOW))
		}, ExitExpired, "", "never reached the coordination service", 0},
		{"refused at the new send", func(_ *testing.T, r *rqRig, _ string) {
			r.fake.OnCreate(rqRefused(ownerv1.Refusal_REFUSAL_CAP))
		}, ExitFailed, "", "has 10 of your requests waiting", 0},
		{"a head that has lapsed", func(_ *testing.T, r *rqRig, _ string) {
			r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				return nil, connect.NewError(connect.CodePermissionDenied, "Expired")
			})
		}, ExitFailed, "", "policy has expired", 0},
		{"a send that used up the 2 minutes", func(_ *testing.T, r *rqRig, id string) {
			r.fake.OnCreate(func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
				r.clock.Add(int64(waitLimit/time.Second) + 1)
				bare, pending := strings.TrimPrefix(id, "r-"), ownerv1.RequestState_REQUEST_STATE_PENDING
				return &agentv1.CreateRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Id: &bare, State: &pending}, nil
			})
			r.decide(id, ownerv1.RequestState_REQUEST_STATE_DENIED, nil, note)
		}, ExitDenied, "Your owner denied r-", "", 0},
		{"a request that the service holds no more", func(_ *testing.T, r *rqRig, _ string) {
			r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				return nil, connect.NewError(connect.CodeNotFound, "no such request")
			})
		}, ExitFailed, "", "then said that it holds no such request", 0},
		{"a service that does not answer", func(_ *testing.T, r *rqRig, _ string) {
			r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
			})
		}, ExitFailed, "", "waiting for r-", 0},
		{"a policy that this machine cannot follow", func(t *testing.T, r *rqRig, id string) {
			r.decide(id, approved, r.approvedBy(r.chain.Admin, 0), "")
			rec, err := agentdir.Load(r.paths.Agent)
			if err != nil {
				t.Fatal(err)
			}
			rec.Anchor.Hash = policydoc.Hash([]byte("another policy"))
			if err := agentdir.Save(r.paths.Agent, rec); err != nil {
				t.Fatal(err)
			}
		}, ExitFailed, "", ". Run tilism wait {id} again. If the same error comes back, a rerun will not mend it, because the coordination service serves " +
			"a different policy at the version that this machine's join token names, or the token names an older policy than this machine has " +
			"already followed. Ask your owner to check that the service serves their current policy. A new token then needs your owner to run " +
			"tilism agent revoke " + rqAgent + " and then tilism agent add " + rqAgent + ", because the owner's tool refuses a name that is still " +
			"in the policy. You then run tilism init agent with that token", 0},
		{"the holder cannot start", func(_ *testing.T, r *rqRig, id string) {
			r.admin.StartLoginAgent = func(context.Context, string, ssh.PublicKey, []byte) error { return errors.New("no process") }
			r.decide(id, approved, r.approvedBy(r.chain.Admin, 0), "")
		}, ExitLook, "", "its certificate is kept, but ssh isn't ready yet", 1},
		{"a login that the policy gives no approval grant", func(t *testing.T, r *rqRig, id string) {
			head := r.chain.Head()
			head.Grants = policydoc.NewList[policydoc.Grant]()
			r.chain = agenttest.NewChain(t, head)
			r.fake.ServePolicies(r.chain.Versions())
			rec, err := agentdir.Load(r.paths.Agent)
			if err != nil {
				t.Fatal(err)
			}
			version, hash := r.chain.Anchor()
			rec.Anchor = &agentdir.Anchor{Version: version, Hash: hash}
			if err := agentdir.Save(r.paths.Agent, rec); err != nil {
				t.Fatal(err)
			}
			r.decide(id, approved, r.approvedBy(r.chain.Admin, 0), "")
		}, ExitLook, "", "Ask your owner to change the policy", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRqRig(t, rqOptions{})
			id := r.asked("deploy")
			tc.setup(t, r, id)
			code, stdout, stderr := r.wait(id)
			tc.err = strings.ReplaceAll(tc.err, "{id}", id)
			if code != tc.code || !strings.Contains(stdout, tc.out) || !strings.Contains(stderr, tc.err) || len(r.approvedFiles()) != tc.files {
				t.Errorf("wait = %d, stdout %q, stderr %q, %d approved files, want exit %d, stdout with %q, stderr with %q and %d files",
					code, stdout, stderr, len(r.approvedFiles()), tc.code, tc.out, tc.err, tc.files)
			}
			if tc.name == "denied" && !strings.Contains(stdout, strconv.Quote(note)) {
				t.Errorf("stdout %q does not hold the note as quoted text %s", stdout, strconv.Quote(note))
			}
			if tc.code == ExitDone && r.holders != 1 {
				t.Errorf("%d login holders were started, want 1", r.holders)
			}
		})
	}
}

func TestWaitRefusesWhatIsNoRequestOfThisMachine(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		says string
	}{
		{"an ID with no r-", []string{strings.Repeat("ab", 16)}, ExitUsage, "is not one"},
		{"an ID of 31 digits", []string{"r-" + strings.Repeat("a", 31)}, ExitUsage, "is not one"},
		{"a change's ID", []string{"c-" + strings.Repeat("a", 32)}, ExitUsage, "change"},
		{"no ID", nil, ExitUsage, "wait takes the ID of 1 request"},
		{"2 IDs", []string{"r-" + strings.Repeat("a", 32), "r-" + strings.Repeat("b", 32)}, ExitUsage, "wait takes the ID of 1 request"},
		{"a request that this machine never made", []string{"r-" + strings.Repeat("a", 32)}, ExitFailed, "this agent made no request r-"},
	}
	r := newRqRig(t, rqOptions{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := r.wait(tc.args...)
			if code != tc.code || stdout != "" || !strings.Contains(stderr, tc.says) {
				t.Errorf("wait %q = %d, stdout %q, stderr %q, want exit %d that says %q", tc.args, code, stdout, stderr, tc.code, tc.says)
			}
		})
	}
	if calls, opens := len(r.fake.Calls()), r.opened(); calls != 0 || opens != 0 {
		t.Errorf("the refusals made %d calls and opened the key %d times, want none", calls, opens)
	}
}

func TestWaitStopsAHoldAtTheDeadline(t *testing.T) {
	r := newRqRig(t, rqOptions{})
	id := r.asked("deploy")
	kept, err := agentdir.LoadRequest(r.paths.Agent, strings.TrimPrefix(id, "r-"))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var calls atomic.Int32
	r.fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
		pending := &agentv1.WaitRequestResponse{Request: &ownerv1.AccessRequest{
			Request: &commonv1.Signed{Payload: kept.Payload, Sig: kept.Sig}, State: ownerv1.RequestState_REQUEST_STATE_PENDING,
		}}
		switch calls.Add(1) {
		case 1:
		case 2:
			r.clock.Add(int64(waitLimit/time.Second) - 1)
		default:
			select {
			case <-release:
			case <-time.After(8 * time.Second):
				return nil, connect.NewError(connect.CodeInternal, "the hold was not ended at the deadline")
			}
		}
		return pending, nil
	})
	began := time.Now()
	code, _, stderr := r.wait(id)
	if code != ExitWaiting || !strings.Contains(stderr, "hasn't decided yet") || len(r.kept()) != 1 {
		t.Errorf("wait = %d, stderr %q with %d requests kept, want exit %d, the line that says to run it again and 1 kept", code, stderr, len(r.kept()), ExitWaiting)
	}
	if took := time.Since(began); took > 6*time.Second {
		t.Errorf("wait took %v with 1 second left at its last hold, want it to end at the deadline", took)
	}
}

func TestWaitEndsAfterTwoMinutesWithNoLockHeld(t *testing.T) {
	tests := []struct {
		name  string
		hold  time.Duration
		calls int
	}{
		{"a service that holds each call for 25 seconds", 25 * time.Second, 6},
		{"a service that answers at once", 0, 1 + maxHolds},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRqRig(t, rqOptions{})
			id := r.asked("deploy")
			kept, err := agentdir.LoadRequest(r.paths.Agent, strings.TrimPrefix(id, "r-"))
			if err != nil {
				t.Fatal(err)
			}
			var (
				mu    sync.Mutex
				locks []error
			)
			r.fake.OnWait(func(req *agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				ml, err := localstate.LockMode(r.paths)
				if err == nil {
					var al *localstate.AgentLock
					if al, err = ml.LockAgent(r.paths); err == nil {
						_ = al.Release()
					}
					_ = ml.Release()
				}
				mu.Lock()
				locks = append(locks, err)
				n := len(locks)
				mu.Unlock()
				if n > 20 {
					return nil, connect.NewError(connect.CodeInternal, "too many holds")
				}
				if req.StateWas != nil {
					r.clock.Add(int64(tc.hold / time.Second))
				}
				return &agentv1.WaitRequestResponse{Request: &ownerv1.AccessRequest{
					Request: &commonv1.Signed{Payload: kept.Payload, Sig: kept.Sig}, State: ownerv1.RequestState_REQUEST_STATE_PENDING,
				}}, nil
			})
			code, _, stderr := r.wait(id)
			if code != ExitWaiting || !strings.Contains(stderr, "hasn't decided yet. Run tilism wait "+id+" again") {
				t.Errorf("wait = %d, stderr %q, want exit %d and the line that says to run it again", code, stderr, ExitWaiting)
			}
			if got := r.waitCalls(); got != tc.calls {
				t.Errorf("wait made %d calls of WaitRequest, want %d", got, tc.calls)
			}
			mu.Lock()
			defer mu.Unlock()
			for i, err := range locks {
				if err != nil {
					t.Errorf("a lock was held during call %d of WaitRequest: %v", i+1, err)
				}
			}
			if len(r.kept()) != 1 {
				t.Errorf("%d requests are kept after a wait that ended pending, want 1", len(r.kept()))
			}
		})
	}
}
