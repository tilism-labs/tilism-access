package agentdir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	waitAgent = "bot"
	waitHost  = "web1"
)

type waitWorld struct {
	rig
	key      *keys.AgentKey
	chain    *agenttest.Chain
	fake     *agenttest.Fake
	paths    localstate.Paths
	delegate agenttest.Key
	other    agenttest.Key
	started  int
	clock    atomic.Int64
	start    time.Time
	req      agentdoc.Request
	kept     KeptRequest
}

func (w *waitWorld) now() time.Time { return time.Unix(w.clock.Load(), 0) }

func (w *waitWorld) move(d time.Duration) { w.clock.Add(int64(d / time.Second)) }

func newWaitWorld(t *testing.T, edits ...func(*policydoc.Doc)) *waitWorld {
	t.Helper()
	w := &waitWorld{rig: newRig(t), delegate: agenttest.NewKey(t), other: agenttest.NewKey(t)}
	w.dir = privateScratch(t)
	w.start = time.Now().Truncate(time.Second)
	w.clock.Store(w.start.Unix())
	w.admin.Now = w.now
	var err error
	if w.key, err = Ensure(t.Context(), w.admin, w.dir); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return t.TempDir()
		}
		return ""
	}
	if w.paths, err = localstate.Resolve(getenv, "", w.dir); err != nil {
		t.Fatal(err)
	}
	head := policydoc.Doc{
		Tenant: testTenant, Expires: w.start.Add(24 * time.Hour).Unix(),
		Hosts: mustEntries(t, policydoc.Entry[policydoc.Host]{Name: waitHost, Value: policydoc.Host{Target: "ops@web1.example.test"}}),
		Agents: mustEntries(t,
			policydoc.Entry[policydoc.Agent]{Name: waitAgent, Value: policydoc.Agent{Key: keyLine(w.key.PublicKey())}},
			policydoc.Entry[policydoc.Agent]{Name: "other", Value: policydoc.Agent{Key: keyLine(w.other.Public())}}),
		Grants: policydoc.NewList(policydoc.Grant{Who: waitAgent, As: "deploy", On: waitHost, Approval: "required", Max: 3600}),
		Delegations: mustEntries(t, policydoc.Entry[policydoc.Delegation]{Name: "ops", Value: policydoc.Delegation{
			Keys: policydoc.NewList(keyLine(w.delegate.Public())), Quorum: 1, Expires: w.start.Add(12 * time.Hour).Unix(),
			Scope: policydoc.Scope{
				Hosts: policydoc.NewList(waitHost), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"), MaxTTL: 3600,
			},
		}}),
	}
	for _, edit := range edits {
		edit(&head)
	}
	w.chain = agenttest.NewChain(t, head)
	w.fake = agenttest.New(t, agenttest.Config{Tenant: testTenant, Agent: waitAgent, Key: w.key.PublicKey(), Now: w.now, Verifier: agenttest.NewVerifier(t)})
	w.fake.ServePolicies(w.chain.Versions())
	version, hash := w.chain.Anchor()
	service := w.fake.Service()
	rec := w.load(t)
	rec.Name, rec.Tenant, rec.InviteID = waitAgent, testTenant, testInvite
	rec.Service, rec.Anchor = &Service{URL: service.URL(), Pin: service.Pin().String()}, &Anchor{Version: version, Hash: hash}
	w.save(t, rec)
	w.admin.StartLoginAgent = keystest.ServeLoginHolder(t, &w.started)

	w.req = agentdoc.Request{
		Account: "deploy", Agent: waitAgent, Host: waitHost, ID: strings.Repeat("ab", 16), Reason: "the nightly migration",
		Tenant: testTenant, TS: uint64(w.start.Unix()), TTL: 3600, //nolint:gosec // G115: a clock after 1970
	}
	raw, err := canon.Encode(&w.req)
	if err != nil {
		t.Fatal(err)
	}
	w.kept = KeptRequest{Payload: raw, Sig: []byte("sig")}
	return w
}

func (w *waitWorld) approval(cert *ssh.Certificate) Approval {
	in := Approval{Kept: w.kept, Req: w.req, Payload: w.kept.Payload}
	if cert != nil {
		in.Cert = cert.Marshal()
	}
	return in
}

func (w *waitWorld) accept(t *testing.T, in Approval) (Accepted, error) {
	t.Helper()
	return Accept(t.Context(), w.admin, w.paths, w.key, "/usr/bin/tilism", in)
}

func (w *waitWorld) certFile(t *testing.T) string { return w.certFileFor(t, w.req.Account, w.req.Host) }

func (w *waitWorld) certFileFor(t *testing.T, account, host string) string {
	t.Helper()
	path, err := localstate.ApprovedCertFile(w.dir, account, host)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func (w *waitWorld) written(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, rel := range []string{"approved", "ssh"} {
		if _, err := os.Lstat(filepath.Join(w.dir, rel)); err == nil {
			out = append(out, rel)
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	return out
}

func TestWaitKeepsOnlyACertificateThatItsPolicyApproves(t *testing.T) {
	otherReq := func(w *waitWorld, edit func(*agentdoc.Request)) agentdoc.Request {
		r := w.req
		edit(&r)
		return r
	}
	tests := []struct {
		name string
		cert func(t *testing.T, w *waitWorld) *ssh.Certificate
		ok   bool
	}{
		{"a key that is no admin or delegation key", func(t *testing.T, w *waitWorld) *ssh.Certificate {
			return w.chain.Cert(t, agenttest.NewKey(t), w.req, w.now())
		}, false},
		{"another principal", func(t *testing.T, w *waitWorld) *ssh.Certificate {
			return w.chain.Cert(t, w.chain.Admin, otherReq(w, func(r *agentdoc.Request) { r.Account = "backup" }), w.now())
		}, false},
		{"another agent's key", func(t *testing.T, w *waitWorld) *ssh.Certificate {
			return w.chain.Cert(t, w.chain.Admin, otherReq(w, func(r *agentdoc.Request) { r.Agent = "other" }), w.now())
		}, false},
		{"a certificate that outlives the head", func(t *testing.T, w *waitWorld) *ssh.Certificate {
			return w.chain.Tweaked(t, w.chain.Admin, w.req, w.now(), func(c *ssh.Certificate) {
				c.ValidBefore = uint64(w.start.Add(48 * time.Hour).Unix()) //nolint:gosec // G115: a clock after 1970
			})
		}, false},
		{"an admin key's", func(t *testing.T, w *waitWorld) *ssh.Certificate {
			return w.chain.Cert(t, w.chain.Admin, w.req, w.now())
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWaitWorld(t)
			got, err := w.accept(t, w.approval(tc.cert(t, w)))
			_, statErr := os.Lstat(w.certFile(t))
			switch {
			case tc.ok && (err != nil || statErr != nil || got.Account != "deploy" || got.Host != waitHost):
				t.Errorf("Accept = %+v, %v with the file %v, want the login ready and the file written", got, err, statErr)
			case !tc.ok && (!errors.Is(err, ErrCertRefused) || !errors.Is(statErr, fs.ErrNotExist) || len(w.written(t)) != 0):
				t.Errorf("Accept = %v with the file %v and %v written, want ErrCertRefused and nothing written", err, statErr, w.written(t))
			}
		})
	}
}

func TestWaitGivesTheKeptCertificateItsLogin(t *testing.T) {
	w := newWaitWorld(t)
	ended := w.certFileFor(t, "ops", "web1")
	if err := os.MkdirAll(filepath.Dir(ended), 0o700); err != nil {
		t.Fatal(err)
	}
	old := w.chain.Tweaked(t, w.chain.Admin, w.req, w.now(), func(c *ssh.Certificate) {
		c.ValidBefore = uint64(w.start.Unix() - 1) //nolint:gosec // G115: a clock after 1970
	})
	if err := os.WriteFile(ended, ssh.MarshalAuthorizedKey(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.accept(t, w.approval(w.chain.Cert(t, w.chain.Admin, w.req, w.now()))); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(filepath.Join(w.dir, "ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), "Match originalhost web1 user deploy exec ") {
		t.Errorf("the config has no login of deploy on web1:\n%s", config)
	}
	if w.started != 1 {
		t.Errorf("%d login holders were started, want 1", w.started)
	}
	if _, err := os.Lstat(ended); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an approved certificate that ended is still there: %v", err)
	}
}

func TestWaitRefusesARequestThatIsNotTheOneItSigned(t *testing.T) {
	w := newWaitWorld(t)
	in := w.approval(w.chain.Cert(t, w.chain.Admin, w.req, w.now()))
	other := w.req
	other.Reason = "something else"
	raw, err := canon.Encode(&other)
	if err != nil {
		t.Fatal(err)
	}
	in.Payload = raw
	if _, err := w.accept(t, in); !errors.Is(err, ErrOtherRequest) || len(w.written(t)) != 0 {
		t.Errorf("Accept = %v with %v written, want ErrOtherRequest and nothing written", err, w.written(t))
	}
}

func TestWaitAcceptsADelegatesCertificateOnlyInItsScope(t *testing.T) {
	tests := []struct {
		name    string
		account string
		ok      bool
	}{
		{"an account inside the scope", "deploy", true},
		{"an account outside the scope", "backup", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWaitWorld(t)
			w.req.Account = tc.account
			raw, err := canon.Encode(&w.req)
			if err != nil {
				t.Fatal(err)
			}
			w.kept.Payload = raw
			_, err = w.accept(t, w.approval(w.chain.Cert(t, w.delegate, w.req, w.now())))
			if tc.ok != (err == nil) || (!tc.ok && (!errors.Is(err, ErrCertRefused) || len(w.written(t)) != 0)) {
				t.Errorf("Accept = %v with %v written, want it to succeed: %v", err, w.written(t), tc.ok)
			}
		})
	}
}

func TestWaitTreatsALateCertificateAsExpired(t *testing.T) {
	w := newWaitWorld(t)
	cert := w.chain.Cert(t, w.chain.Admin, w.req, w.now().Add(-16*time.Minute))
	if _, err := w.accept(t, w.approval(cert)); !errors.Is(err, agentdoc.ErrWindow) || len(w.written(t)) != 0 {
		t.Errorf("Accept = %v with %v written, want agentdoc.ErrWindow and nothing written", err, w.written(t))
	}
}

func TestWaitResumesAfterItWroteTheCertificate(t *testing.T) {
	w := newWaitWorld(t)
	cert := w.chain.Cert(t, w.chain.Admin, w.req, w.now())
	if err := localstate.WriteFile(w.certFile(t), ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
	w.move(20 * time.Minute)
	got, err := w.accept(t, w.approval(cert))
	if err != nil || got.Host != waitHost {
		t.Fatalf("Accept = %+v, %v, want the login ready from the kept certificate", got, err)
	}
	if _, err := os.Lstat(filepath.Join(w.dir, "ssh", "config")); err != nil {
		t.Errorf("the resumed run wrote no config: %v", err)
	}
	later := w.chain.Cert(t, w.chain.Admin, w.req, w.now().Add(-19*time.Minute))
	if _, err := w.accept(t, w.approval(later)); !errors.Is(err, agentdoc.ErrWindow) {
		t.Errorf("a certificate that is not the kept one gave %v, want %v", err, agentdoc.ErrWindow)
	}
	second := w.req
	second.ID = strings.Repeat("cd", 16)
	raw, err := canon.Encode(&second)
	if err != nil {
		t.Fatal(err)
	}
	w.req, w.kept.Payload = second, raw
	if _, err := w.accept(t, w.approval(cert)); !errors.Is(err, ErrCertRefused) {
		t.Errorf("request r2 answered with the certificate kept for r1 gave %v, want %v", err, ErrCertRefused)
	}
}

func TestWaitNeedsACertificateThatItsPolicyCanBuildAndThatHasNotEnded(t *testing.T) {
	tests := []struct {
		name string
		edit func(t *testing.T, w *waitWorld, in *Approval)
		want error
	}{
		{"no certificate", func(_ *testing.T, _ *waitWorld, in *Approval) { in.Cert = nil }, ErrNoCertificate},
		{"bytes that are no key", func(_ *testing.T, _ *waitWorld, in *Approval) { in.Cert = []byte("junk") }, ErrNoCertificate},
		{"a key that is no certificate", func(_ *testing.T, w *waitWorld, in *Approval) { in.Cert = w.other.Public().Marshal() }, ErrNoCertificate},
		{"a host certificate", func(t *testing.T, w *waitWorld, in *Approval) {
			in.Cert = w.chain.Tweaked(t, w.chain.Admin, w.req, w.now(), func(c *ssh.Certificate) { c.CertType = ssh.HostCert }).Marshal()
		}, ErrNoCertificate},
		{"a certificate that has ended", func(t *testing.T, w *waitWorld, in *Approval) {
			in.Cert = w.chain.Tweaked(t, w.chain.Admin, w.req, w.now(), func(c *ssh.Certificate) {
				c.ValidBefore = uint64(w.start.Unix()) //nolint:gosec // G115: a clock after 1970
			}).Marshal()
		}, ErrCertEnded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWaitWorld(t)
			in := w.approval(w.chain.Cert(t, w.chain.Admin, w.req, w.now()))
			tc.edit(t, w, &in)
			if _, err := w.accept(t, in); !errors.Is(err, tc.want) || len(w.written(t)) != 0 {
				t.Errorf("Accept = %v with %v written, want %v and nothing written", err, w.written(t), tc.want)
			}
		})
	}
}

func manyHostsWithNoTarget(t *testing.T) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		hosts := []policydoc.Entry[policydoc.Host]{{Name: waitHost, Value: policydoc.Host{Target: "ops@web1.example.test"}}}
		for i := range 70 {
			hosts = append(hosts, policydoc.Entry[policydoc.Host]{Name: fmt.Sprintf("h%03d", i), Value: policydoc.Host{}})
		}
		d.Hosts = mustEntries(t, hosts...)
		d.Roles = mustEntries(t, policydoc.Entry[policydoc.Role]{Name: "runner", Value: policydoc.Role{Account: "runner"}})
		d.Grants = policydoc.NewList(
			policydoc.Grant{Who: waitAgent, As: "deploy", On: waitHost, Approval: "required", Max: 3600},
			policydoc.Grant{Who: waitAgent, As: "runner", On: "*"},
		)
	}
}

func TestWaitKeepsTheCertificateWhenItsLoginCannotBeMade(t *testing.T) {
	tests := []struct {
		name  string
		edits func(t *testing.T) []func(*policydoc.Doc)
	}{
		{"the head leaves out no other login", func(*testing.T) []func(*policydoc.Doc) { return nil }},
		{"the head leaves out 70 other logins", func(t *testing.T) []func(*policydoc.Doc) {
			return []func(*policydoc.Doc){manyHostsWithNoTarget(t)}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWaitWorld(t, tc.edits(t)...)
			w.req.Account = "backup"
			raw, err := canon.Encode(&w.req)
			if err != nil {
				t.Fatal(err)
			}
			w.kept.Payload = raw
			_, err = w.accept(t, w.approval(w.chain.Cert(t, w.chain.Admin, w.req, w.now())))
			if !errors.Is(err, ErrCertKept) || !strings.Contains(err.Error(), "backup@web1") || !strings.Contains(err.Error(), "no approval grant") {
				t.Errorf("Accept = %v, want ErrCertKept that names backup@web1 and the missing grant", err)
			}
			if _, statErr := os.Lstat(w.certFile(t)); statErr != nil {
				t.Errorf("the certificate is not kept: %v", statErr)
			}
			if w.started != 0 {
				t.Errorf("a login holder was started for a login that the config does not have")
			}
		})
	}
}

func TestPrepareLoginRefusesALoginWhoseCertificateIsNotKept(t *testing.T) {
	w := newWaitWorld(t)
	path := w.certFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := sshconfig.AgentInput{Dir: w.dir, Exe: "/usr/bin/tilism", Head: w.chain.Head(), Agent: waitAgent, Key: w.key.PublicKey()}
	err := prepareLogin(t.Context(), w.admin, cfg, sshconfig.Login{Account: w.req.Account, Host: w.req.Host}, w.now())
	if err == nil || !strings.Contains(err.Error(), "deploy@web1") {
		t.Errorf("prepareLogin = %v, want a refusal that names deploy@web1", err)
	}
	if _, statErr := os.Lstat(filepath.Join(w.dir, "ssh")); !errors.Is(statErr, fs.ErrNotExist) || w.started != 0 {
		t.Errorf("the refused login left an ssh config (%v) or started %d login holders", statErr, w.started)
	}
}

func (w *waitWorld) raceOnAdvance(t *testing.T) {
	t.Helper()
	var reads atomic.Int32
	w.fake.OnGetPolicy(func(uint64) {
		if reads.Add(1) != 2 {
			return
		}
		if _, err := Follow(t.Context(), w.dir, w.key.Read, w.now()); err != nil {
			t.Errorf("the follower that was to win: %v", err)
		}
	})
}

func TestFollowGoesOnFromTheHeadOfARacerThatWon(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, w *waitWorld) error
	}{
		{"wait keeps the approved certificate", func(t *testing.T, w *waitWorld) error {
			_, err := w.accept(t, w.approval(w.chain.Cert(t, w.chain.Admin, w.req, w.now())))
			if _, statErr := os.Lstat(w.certFile(t)); err == nil && statErr != nil {
				t.Errorf("Accept said nothing and the certificate is not kept: %v", statErr)
			}
			return err
		}},
		{"the follower that ensure and init agent call", func(t *testing.T, w *waitWorld) error {
			_, name, err := FollowAs(t.Context(), w.dir, w.key, w.now())
			if err == nil && name != waitAgent {
				t.Errorf("FollowAs named the agent %q, want %q", name, waitAgent)
			}
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWaitWorld(t)
			w.raceOnAdvance(t)
			if err := tc.run(t, w); err != nil {
				t.Errorf("a follower that lost the race ended with %v, want to follow on from the winner's head", err)
			}
		})
	}
}
