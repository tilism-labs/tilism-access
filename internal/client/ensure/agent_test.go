package ensure

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/agentdir"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/routinecert"
)

const (
	agentTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	agentName   = "bot"
	agentAlias  = "deploy.web1"
)

type certAnswer func(ctx context.Context, ask agentdoc.Ask, call int) (*agentv1.RequestCertResponse, error)

type agentRig struct {
	t       *testing.T
	dir     string
	exe     string
	store   *secretstoretest.Fake
	admin   keys.Admin
	fake    *agenttest.Fake
	pub     ssh.PublicKey
	ca      ssh.Signer
	head    policydoc.Doc
	out     *lockedBuffer
	started int
	now     atomic.Int64

	follows   atomic.Int32
	followErr error
	asks      atomic.Int32
	answer    certAnswer
}

func newAgentRig(t *testing.T) *agentRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "e") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	exe := filepath.Join(t.TempDir(), "tilism")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs, in its own temporary directory
		t.Fatal(err)
	}
	r := &agentRig{t: t, dir: dir, exe: exe, store: secretstoretest.New(t, "fake-store"), out: &lockedBuffer{}, ca: newAgentSigner(t)}
	r.now.Store(epoch.Unix())
	r.admin = keys.Admin{Stores: r.store, Now: r.clock, Getenv: func(string) string { return "" }}
	r.admin.StartLoginAgent = keystest.ServeLoginHolder(t, &r.started)
	key, err := agentdir.Ensure(t.Context(), r.admin, dir)
	if err != nil {
		t.Fatal(err)
	}
	r.pub = key.PublicKey()
	r.head = r.newHead()
	r.fake = agenttest.New(t, agenttest.Config{Tenant: agentTenant, Agent: agentName, Key: r.pub, Now: r.clock, Verifier: agenttest.NewVerifier(t)})
	r.answer = r.goodAnswer
	r.fake.OnRequestCert(func(ctx context.Context, ask agentdoc.Ask) (*agentv1.RequestCertResponse, error) {
		return r.answer(ctx, ask, int(r.asks.Add(1)))
	})
	rec, err := agentdir.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.Tenant, rec.Name, rec.InviteID = agentTenant, agentName, "0123456789abcdef0123456789abcdef"
	rec.Service = &agentdir.Service{URL: r.fake.Service().URL(), Pin: r.fake.Service().Pin().String()}
	rec.Anchor = &agentdir.Anchor{Version: 1, Hash: policydoc.Hash([]byte("the first policy"))}
	if err := agentdir.Save(dir, rec); err != nil {
		t.Fatal(err)
	}
	return r
}

func newAgentSigner(t *testing.T) ssh.Signer {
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

func lineOf(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func (r *agentRig) newHead() policydoc.Doc {
	r.t.Helper()
	entries := func(pairs ...policydoc.Entry[policydoc.Host]) policydoc.Entries[policydoc.Host] {
		e, err := policydoc.NewEntries(pairs...)
		if err != nil {
			r.t.Fatal(err)
		}
		return e
	}
	agents, err := policydoc.NewEntries(policydoc.Entry[policydoc.Agent]{Name: agentName, Value: policydoc.Agent{Key: lineOf(r.pub)}})
	if err != nil {
		r.t.Fatal(err)
	}
	roles, err := policydoc.NewEntries(policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
	if err != nil {
		r.t.Fatal(err)
	}
	return policydoc.Doc{
		Tenant: agentTenant, Version: 1, Expires: 2_000_000_000,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: lineOf(newAgentSigner(r.t).PublicKey()), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		RoutineCA:      lineOf(r.ca.PublicKey()), RoutineCAOperator: names.OperatorCustomer,
		Hosts:  entries(policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "ops@web1.example.test"}}),
		Agents: agents, Roles: roles,
		Grants: policydoc.NewList(policydoc.Grant{Who: agentName, As: "deploy", On: "web1", TTL: 3600}),
	}
}

func (r *agentRig) clock() time.Time { return time.Unix(r.now.Load(), 0) }

func (r *agentRig) goodAnswer(_ context.Context, ask agentdoc.Ask, _ int) (*agentv1.RequestCertResponse, error) {
	return r.certFor(ask, nil, r.ca)
}

func (r *agentRig) certFor(ask agentdoc.Ask, mod func(*ssh.Certificate), signer ssh.Signer) (*agentv1.RequestCertResponse, error) {
	cert, err := routinecert.Build(r.head, agentTenant, ask, r.clock())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error())
	}
	if mod != nil {
		mod(cert)
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error())
	}
	return &agentv1.RequestCertResponse{Certs: [][]byte{cert.Marshal()}, NotAfter: cert.ValidBefore}, nil
}

func refuses(code connect.Code, msg string) certAnswer {
	return func(context.Context, agentdoc.Ask, int) (*agentv1.RequestCertResponse, error) {
		return nil, connect.NewError(code, msg)
	}
}

func (r *agentRig) refusesAsTheCADoes(open *atomic.Bool, code connect.Code, msg string) certAnswer {
	var mu sync.Mutex
	refused := map[string]bool{}
	return func(ctx context.Context, ask agentdoc.Ask, call int) (*agentv1.RequestCertResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if !open.Load() || refused[ask.ID] {
			refused[ask.ID] = true
			return nil, connect.NewError(code, msg)
		}
		return r.goodAnswer(ctx, ask, call)
	}
}

func holdsTheCall(ctx context.Context, _ agentdoc.Ask, _ int) (*agentv1.RequestCertResponse, error) {
	<-ctx.Done()
	return nil, connect.NewError(connect.CodeUnavailable, "no answer")
}

func (r *agentRig) input(host string) AgentInput {
	return AgentInput{
		Dir: r.dir, Host: host, Now: r.clock, Err: r.out, Admin: r.admin, Budget: AgentBudget, Exe: r.exe,
		Follow: func(context.Context, *keys.AgentKey) (policydoc.Doc, string, error) {
			r.follows.Add(1)
			if r.followErr != nil {
				return policydoc.Doc{}, "", r.followErr
			}
			return r.head, agentName, nil
		},
	}
}

func (r *agentRig) run() error { return RunAgent(r.t.Context(), r.input(agentAlias)) }

func (r *agentRig) hold() {
	r.t.Helper()
	if _, err := agentdir.HoldLoginKey(r.t.Context(), r.admin, r.dir, true); err != nil {
		r.t.Fatal(err)
	}
}

func (r *agentRig) certPath() string {
	r.t.Helper()
	p, err := localstate.RoutineCertFile(r.dir, agentAlias)
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *agentRig) keptCert() *ssh.Certificate {
	r.t.Helper()
	raw, err := os.ReadFile(r.certPath())
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		r.t.Fatalf("the routine certificate file is not a key line: %v", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		r.t.Fatal("the routine certificate file holds a key and not a certificate")
	}
	return cert
}

func (r *agentRig) writeCert(after int64, life time.Duration) {
	r.writeCertNamed(agentName, after, life)
}

func (r *agentRig) writeCertNamed(keyID string, after int64, life time.Duration) {
	r.t.Helper()
	cert := &ssh.Certificate{
		Key: r.pub, CertType: ssh.UserCert, KeyId: keyID, ValidPrincipals: []string{"deploy@web1"},
		ValidAfter: uint64(after), ValidBefore: uint64(after + int64(life/time.Second)), //nolint:gosec // G115: the times of a test after 1970
	}
	if err := cert.SignCert(rand.Reader, r.ca); err != nil {
		r.t.Fatal(err)
	}
	if err := localstate.WriteFile(r.certPath(), ssh.MarshalAuthorizedKey(cert)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *agentRig) recordExists() bool {
	_, err := os.Stat(filepath.Join(r.dir, RecordFile))
	return err == nil
}

func (r *agentRig) certBodies() [][]byte {
	var out [][]byte
	for _, c := range r.fake.Calls() {
		if strings.HasSuffix(c.Procedure, "/RequestCert") {
			out = append(out, c.Body)
		}
	}
	return out
}

func TestAgentEnsureKeepsOnlyWhatTheRoutineCAsCheckAccepts(t *testing.T) {
	other := newAgentSigner(t)
	tests := []struct {
		name   string
		mod    func(r *agentRig, c *ssh.Certificate)
		signer func(r *agentRig) ssh.Signer
		good   bool
	}{
		{name: "signed by another key than the head's routine CA", signer: func(*agentRig) ssh.Signer { return other }},
		{name: "for another principal", mod: func(_ *agentRig, c *ssh.Certificate) { c.ValidPrincipals = []string{"root@web1"} }},
		{name: "ending after the head does", mod: func(r *agentRig, c *ssh.Certificate) { c.ValidBefore = uint64(r.head.Expires) + 3600 }}, //nolint:gosec // G115: a test's expiry in 2033
		{name: "for another agent's key", mod: func(_ *agentRig, c *ssh.Certificate) { c.Key = other.PublicKey() }},
		{name: "a good certificate", good: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newAgentRig(t)
			r.answer = func(_ context.Context, ask agentdoc.Ask, _ int) (*agentv1.RequestCertResponse, error) {
				signer := r.ca
				if tc.signer != nil {
					signer = tc.signer(r)
				}
				return r.certFor(ask, func(c *ssh.Certificate) {
					if tc.mod != nil {
						tc.mod(r, c)
					}
				}, signer)
			}

			if err := r.run(); err != nil {
				t.Fatalf("RunAgent = %v, want nil with nobody at a terminal", err)
			}

			_, _, askErr := agentdir.LoadAsk(r.dir, agentAlias)
			cert := r.keptCert()
			if tc.good {
				if cert == nil || cert.KeyId != agentName || r.recordExists() || askErr == nil || !strings.Contains(r.out.String(), "certificate for "+agentAlias+" until") {
					t.Errorf("after a good certificate: kept %v, record %v, ask error %v, said %q, want the certificate, no record, no ask and the line", cert != nil, r.recordExists(), askErr, r.out.String())
				}
				agenttest.AssertNoSecret(t, r.certBodies(), r.store.Plain())
				return
			}
			if cert != nil || !r.recordExists() || askErr != nil || strings.Count(r.out.String(), "\n") != 1 {
				t.Errorf("after a certificate that Check refuses: kept %v, record %v, ask error %v, said %q, want no certificate, a record, the ask and 1 line", cert != nil, r.recordExists(), askErr, r.out.String())
			}
		})
	}
}

func TestAgentEnsureSendsItsKeptAskAgainAfterALostAnswer(t *testing.T) {
	tests := []struct {
		name  string
		first certAnswer
		again bool
	}{
		{"in the same run", refuses(connect.CodeUnavailable, "no answer"), true},
		{"in the next run", holdsTheCall, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newAgentRig(t)
			r.answer = func(ctx context.Context, ask agentdoc.Ask, call int) (*agentv1.RequestCertResponse, error) {
				if call == 1 {
					return tc.first(ctx, ask, call)
				}
				return r.goodAnswer(ctx, ask, call)
			}
			in := r.input(agentAlias)
			in.Budget = 400 * time.Millisecond
			if tc.again {
				in.Budget = AgentBudget
			}
			if err := RunAgent(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			if !tc.again {
				if r.keptCert() != nil {
					t.Fatal("the first run kept a certificate that the CA never gave")
				}
				in = r.input(agentAlias)
				in.ByHand = true
				if err := RunAgent(t.Context(), in); err != nil {
					t.Fatal(err)
				}
			}
			bodies := r.certBodies()
			if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) || r.keptCert() == nil {
				t.Errorf("the service read %d asks, equal: %v, and the certificate is kept: %v, want 2 calls with the same bytes and a certificate", len(bodies), len(bodies) == 2 && bytes.Equal(bodies[0], bodies[1]), r.keptCert() != nil)
			}
		})
	}
}

func TestAgentEnsureMakesANewAskAfterThreeHundredSeconds(t *testing.T) {
	tests := []struct {
		after   time.Duration
		wantNew bool
	}{{299 * time.Second, false}, {301 * time.Second, true}}
	for _, tc := range tests {
		t.Run(tc.after.String(), func(t *testing.T) {
			r := newAgentRig(t)
			r.answer = func(ctx context.Context, ask agentdoc.Ask, call int) (*agentv1.RequestCertResponse, error) {
				if call == 1 {
					return holdsTheCall(ctx, ask, call)
				}
				return r.goodAnswer(ctx, ask, call)
			}
			in := r.input(agentAlias)
			in.Budget = 400 * time.Millisecond
			if err := RunAgent(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			r.now.Add(int64(tc.after / time.Second))
			in = r.input(agentAlias)
			in.ByHand = true
			if err := RunAgent(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			asked := r.fake.Asked()
			if len(asked) != 2 || (asked[0].ID != asked[1].ID) != tc.wantNew || r.keptCert() == nil {
				t.Errorf("the CA read the asks %+v after %v, want a new ID: %v, and a certificate", asked, tc.after, tc.wantNew)
			}
		})
	}
}

func TestAgentEnsureSignsANewAskAfterTheCARefusedOne(t *testing.T) {
	r := newAgentRig(t)
	var fixed atomic.Bool
	r.answer = r.refusesAsTheCADoes(&fixed, connect.CodePermissionDenied, "Scope")
	if err := r.run(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentdir.LoadAsk(r.dir, agentAlias); err == nil {
		t.Error("the ask that the CA refused is still kept")
	}
	fixed.Store(true)
	r.now.Add(60)
	in := r.input(agentAlias)
	in.ByHand = true

	if err := RunAgent(t.Context(), in); err != nil {
		t.Fatal(err)
	}

	asked := r.fake.Asked()
	if len(asked) != 2 || asked[0].ID == asked[1].ID || r.keptCert() == nil {
		t.Errorf("the CA read the asks %+v, want 2 with different IDs, and a certificate after the grant was fixed", asked)
	}
}

func TestAgentEnsureWithAGoodCertificateCallsNothing(t *testing.T) {
	for _, keyID := range []string{agentName, "the-name-before-the-rename"} {
		t.Run(keyID, func(t *testing.T) {
			r := newAgentRig(t)
			r.hold()
			r.writeCertNamed(keyID, r.clock().Unix(), time.Hour)
			opens, started := r.store.Opens(), r.started

			if err := r.run(); err != nil {
				t.Fatal(err)
			}

			if calls, follows := len(r.fake.Calls()), r.follows.Load(); calls != 0 || follows != 0 || r.store.Opens() != opens || r.started != started || r.out.String() != "" {
				t.Errorf("a good certificate cost %d calls, %d follows, %d opens and %d starts, and said %q, want none", calls, follows, r.store.Opens()-opens, r.started-started, r.out.String())
			}
		})
	}
}

func TestAgentEnsureRenewsPastTwoThirdsOfTheLife(t *testing.T) {
	tests := []struct {
		at        float64
		wantAsked int
	}{{0.66, 0}, {0.67, 1}}
	for _, tc := range tests {
		t.Run(strconv.FormatFloat(tc.at, 'f', 2, 64), func(t *testing.T) {
			r := newAgentRig(t)
			r.hold()
			after := r.clock().Unix()
			r.writeCert(after, time.Hour)
			r.now.Store(after + int64(tc.at*3600))

			if err := r.run(); err != nil {
				t.Fatal(err)
			}
			if asked := len(r.fake.Asked()); asked != tc.wantAsked {
				t.Errorf("the CA was asked %d times at %.0f%% of the life, want %d", asked, tc.at*100, tc.wantAsked)
			}
		})
	}
}

func TestAgentEnsureEndsWithinItsBudget(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run("terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
			r := newAgentRig(t)
			r.answer = holdsTheCall
			in := r.input(agentAlias)
			in.Budget, in.Terminal = 400*time.Millisecond, terminal
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			start := time.Now()
			err := RunAgent(ctx, in)
			took := time.Since(start)

			if took > in.Budget+time.Second || (err != nil) != terminal || !r.recordExists() || r.keptCert() != nil || len(r.certBodies()) > 2 {
				t.Errorf("RunAgent = %v after %v with %d calls, record %v, want its end within %v, an error only for a terminal, a record, no certificate and at most 2 calls", err, took, len(r.certBodies()), r.recordExists(), in.Budget+time.Second)
			}
			if !terminal && strings.Count(r.out.String(), "\n") != 1 {
				t.Errorf("a run with nobody at a terminal said %q, want 1 line", r.out.String())
			}
		})
	}
}

func TestAgentEnsureSaysWhyItCannotRenew(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, r *agentRig)
		says  string
	}{
		{"an agent directory with no setup", func(t *testing.T, r *agentRig) {
			if err := os.Remove(filepath.Join(r.dir, agentdir.RecordFile)); err != nil {
				t.Fatal(err)
			}
		}, "this machine's agent isn't set up"},
		{"a head that has lapsed", func(_ *testing.T, r *agentRig) { r.followErr = coordinator.ErrAgentPolicyExpired }, "policy has expired"},
		{"a key that the head doesn't hold", func(_ *testing.T, r *agentRig) { r.followErr = agentdir.ErrNotInHead }, "doesn't list this agent's key"},
		{"a follower that fails", func(_ *testing.T, r *agentRig) { r.followErr = errors.New("the service is down") }, "the service is down"},
		{"the CA's refusal", func(_ *testing.T, r *agentRig) { r.answer = refuses(connect.CodePermissionDenied, "Scope") }, "refused the certificate for deploy.web1"},
		{"the hosted CA's Released for a head that names the hosted CA", func(_ *testing.T, r *agentRig) {
			r.head.CAHost = policydoc.CAHost{Name: names.HostedCAHost, RelayKey: r.head.CAHost.RelayKey}
			r.answer = refuses(connect.CodePermissionDenied, "Released")
		}, "Ask your owner to run tilism ca managed."},
		{"the hosted CA's Released for a head that names a server", func(_ *testing.T, r *agentRig) { r.answer = refuses(connect.CodePermissionDenied, "Released") }, "the routine CA refused the certificate for deploy.web1: \"Released\""},
		{"a failed holder start", func(_ *testing.T, r *agentRig) {
			r.admin.StartLoginAgent = func(context.Context, string, ssh.PublicKey, []byte) error { return errors.New("no process") }
		}, "can't hold the agent's key for ssh"},
	}
	for _, tc := range tests {
		for _, terminal := range []bool{false, true} {
			t.Run(tc.name+", terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
				r := newAgentRig(t)
				tc.setup(t, r)
				in := r.input(agentAlias)
				in.Terminal = terminal

				err := RunAgent(t.Context(), in)

				if terminal {
					if err == nil || !strings.Contains(err.Error(), tc.says) || r.out.String() != "" {
						t.Errorf("RunAgent = %v and said %q, want an error that says %q and no line", err, r.out.String(), tc.says)
					}
				} else if err != nil || !strings.Contains(r.out.String(), tc.says) || strings.Count(r.out.String(), "\n") != 1 {
					t.Errorf("RunAgent = %v and said %q, want nil and 1 line that says %q", err, r.out.String(), tc.says)
				}
				if !r.recordExists() || r.keptCert() != nil {
					t.Errorf("record %v and certificate %v, want a record and no certificate", r.recordExists(), r.keptCert() != nil)
				}
			})
		}
	}
}

func TestAgentEnsureStaysQuietForTenMinutesAfterAFailure(t *testing.T) {
	r := newAgentRig(t)
	r.answer = refuses(connect.CodePermissionDenied, "Scope")
	for i, step := range []struct {
		after  time.Duration
		wantAt int32
	}{{0, 1}, {time.Minute, 1}, {11 * time.Minute, 2}} {
		r.now.Store(epoch.Unix() + int64(step.after/time.Second))
		before := r.out.String()
		if err := r.run(); err != nil {
			t.Fatal(err)
		}
		said := strings.TrimPrefix(r.out.String(), before)
		if got := r.asks.Load(); got != step.wantAt || (i == 1 && said != "") {
			t.Errorf("run %d: the CA has answered %d calls and the run said %q, want %d calls and nothing in the second", i+1, got, said, step.wantAt)
		}
	}
}

func TestAgentEnsureRenewsWhileTheModeAndAgentLocksAreHeld(t *testing.T) {
	r := newAgentRig(t)
	p := localstate.Paths{ModeLock: filepath.Join(t.TempDir(), "mode.lock"), Agent: r.dir}
	mode, err := localstate.LockMode(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mode.Release() }()
	agent, err := mode.LockAgent(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agent.Release() }()
	in := r.input(agentAlias)
	in.Budget = 5 * time.Second

	start := time.Now()
	if err := RunAgent(t.Context(), in); err != nil || r.keptCert() == nil || time.Since(start) > 3*time.Second {
		t.Errorf("RunAgent while a setup command holds its locks = %v after %v, certificate kept %v, want a certificate at once", err, time.Since(start), r.keptCert() != nil)
	}
	if _, err := os.Stat(r.loginsFile()); err == nil {
		t.Error("ensure wrote the logins while a setup command held the agent lock")
	}
}

func TestAgentEnsureStartsTheHolderAndAsksNothingForAnApprovedLogin(t *testing.T) {
	r := newAgentRig(t)
	for run := 1; run <= 2; run++ {
		if err := RunAgent(t.Context(), r.input("web1")); err != nil {
			t.Fatal(err)
		}
		if r.started != 1 || r.asks.Load() != 0 || r.out.String() != "" || r.recordExists() {
			t.Fatalf("run %d: %d holders started, %d asks and %q said, record %v, want 1 start in all, no ask and no word", run, r.started, r.asks.Load(), r.out.String(), r.recordExists())
		}
	}
}

func TestAgentEnsureStartsTheHolderWhateverTheRecordSays(t *testing.T) {
	tests := []struct {
		name        string
		startsAgain bool
		wantStarted int
	}{{"a holder that can start", true, 1}, {"a holder that still can't start", false, 0}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newAgentRig(t)
			working := r.admin.StartLoginAgent
			r.admin.StartLoginAgent = func(context.Context, string, ssh.PublicKey, []byte) error { return errors.New("no process") }
			if err := r.run(); err != nil || !r.recordExists() || strings.Count(r.out.String(), "\n") != 1 {
				t.Fatalf("the first run = %v, record %v, said %q, want nil, a record and 1 line", err, r.recordExists(), r.out.String())
			}
			if tc.startsAgain {
				r.admin.StartLoginAgent = working
			}
			r.now.Add(60)

			if err := r.run(); err != nil {
				t.Fatal(err)
			}

			if r.started != tc.wantStarted || r.asks.Load() != 0 || strings.Count(r.out.String(), "\n") != 1 {
				t.Errorf("%d holders started, %d asks, said %q, want %d starts, no ask and only the line of the first run", r.started, r.asks.Load(), r.out.String(), tc.wantStarted)
			}
		})
	}
}

func (r *agentRig) loginsFile() string { return sshconfig.AgentLoginsPath(r.dir) }

func (r *agentRig) writeSSHFilesFrom(head policydoc.Doc) {
	r.t.Helper()
	if err := agentdir.WriteSSHFiles(r.dir, r.exe, head, agentName, r.pub, r.clock()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *agentRig) resolves(name string) bool {
	r.t.Helper()
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		r.t.Skip("ssh is not installed")
	}
	cmd := exec.CommandContext(r.t.Context(), sshPath, "-G", "-F", sshconfig.ConfigPath(r.dir), name) //nolint:gosec // G204: the test's own ssh line, on files in its temporary directory
	cmd.Env = []string{"HOME=" + r.t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("ssh -G %s: %v\n%s", name, err, out)
	}
	return strings.Contains(string(out), "\nhostkeyalias web1\n")
}

func TestEnsureGivesAGrantThatTheHeadGainedItsLogin(t *testing.T) {
	r := newAgentRig(t)
	gained := r.head
	r.head.Grants = policydoc.NewList[policydoc.Grant]()
	r.writeSSHFilesFrom(r.head)
	if r.resolves(agentAlias) {
		t.Fatalf("the config resolves %s from a head with no grant for it", agentAlias)
	}

	r.head = gained
	if err := r.run(); err != nil {
		t.Fatal(err)
	}

	if !r.resolves(agentAlias) {
		t.Errorf("the config does not resolve %s after ensure followed a head that grants it. The logins are\n%s", agentAlias, readFile(t, r.loginsFile()))
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAgentEnsureRenewsWhenItCannotRewriteTheSSHFiles(t *testing.T) {
	r := newAgentRig(t)
	if err := os.MkdirAll(filepath.Join(r.loginsFile(), "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := r.run(); err != nil {
		t.Fatalf("RunAgent = %v, want nil: a login that can't be written does not fail the renewal", err)
	}

	if r.keptCert() == nil || r.recordExists() || strings.Count(r.out.String(), "could not refresh the agent's ssh files") != 1 {
		t.Errorf("certificate kept %v, record %v, said %q, want a certificate, no record and 1 line about the ssh files", r.keptCert() != nil, r.recordExists(), r.out.String())
	}
}

func TestEnsureRefusesAHostOutsideItsGrammarBeforeItFollowsOrWrites(t *testing.T) {
	for i, host := range []string{"a'b", "a$(id)b", "-oProxyCommand=x"} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			r := newAgentRig(t)
			if err := RunAgent(t.Context(), r.input(host)); !errors.Is(err, ErrHost) {
				t.Fatalf("RunAgent(%q) = %v, want %v", host, err, ErrHost)
			}
			if _, err := os.Stat(r.loginsFile()); r.follows.Load() != 0 || err == nil {
				t.Errorf("RunAgent(%q) followed %d times and the logins file's state is %v, want no follow and no file", host, r.follows.Load(), err)
			}
		})
	}
}
