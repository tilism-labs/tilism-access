package ca

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/routinecert"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type judgeCase struct {
	heads      Heads
	key, relay int
	hosted     bool
	revoked    bool
	ask        agentdoc.Ask
	by         int
	agent      string
	spent      *agentdoc.Ask
	damaged    bool
}

func TestJudgeAnswersEachCheckWithItsRefusal(t *testing.T) {
	v := newVerifier(t)
	head := mustHead(t, v, headDoc())
	for _, row := range []struct {
		name string
		edit func(c *judgeCase)
		want ownerv1.Refusal
	}{
		{"an ask that a routine grant covers", nil, pass},
		{"an envelope's command for root", func(c *judgeCase) {
			c.ask.Agent, c.ask.Account, c.ask.Command, c.by, c.agent = "agent-n", "root", "/usr/bin/id", agentN, "agent-n"
		}, pass},
		{"no head", func(c *judgeCase) { c.heads = fixedHeads{} }, ownerv1.Refusal_REFUSAL_EXPIRED},
		{"a head that has expired", func(c *judgeCase) { c.heads = fixedHeads{err: errHead} }, ownerv1.Refusal_REFUSAL_EXPIRED},
		{"a head whose routine_ca is another key", func(c *judgeCase) { c.key = strayKey }, ownerv1.Refusal_REFUSAL_RELEASED},
		{"a head whose relay key is another key", func(c *judgeCase) { c.relay = strayKey }, ownerv1.Refusal_REFUSAL_RELEASED},
		{"a customer's head under the hosted CA", func(c *judgeCase) { c.hosted = true }, ownerv1.Refusal_REFUSAL_RELEASED},
		{"an ask that another key signed", func(c *judgeCase) { c.by = strayKey }, ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY},
		{"an ask that names another agent than the job's", func(c *judgeCase) { c.ask.Agent = "agent-n" }, ownerv1.Refusal_REFUSAL_SCOPE},
		{"an ask that names another tenant's ID", func(c *judgeCase) { c.ask.Tenant = otherTenant }, ownerv1.Refusal_REFUSAL_SCOPE},
		{"an ID that other bytes spent", func(c *judgeCase) {
			other := c.ask
			other.TTL = 300
			c.spent = &other
		}, ownerv1.Refusal_REFUSAL_INVALID},
		{"an ID whose spend file cannot be read", func(c *judgeCase) { c.damaged = true }, ownerv1.Refusal_REFUSAL_INVALID},
		{"a ts more than 300 seconds behind the clock", func(c *judgeCase) { c.ask.TS -= 301 }, ownerv1.Refusal_REFUSAL_WINDOW},
		{"an ask that a record revokes", func(c *judgeCase) { c.revoked = true }, ownerv1.Refusal_REFUSAL_REVOKED},
		{"an account that no grant gives", func(c *judgeCase) { c.ask.Account = "ops" }, ownerv1.Refusal_REFUSAL_SCOPE},
		{"an ID whose first 8 bytes are 0", func(c *judgeCase) { c.ask.ID = "0000000000000000" + askID[16:] }, ownerv1.Refusal_REFUSAL_INVALID},
	} {
		t.Run(row.name, func(t *testing.T) {
			c := judgeCase{heads: fixedHeads{head: head, ok: true}, key: caKey, relay: relayKey, ask: baseAsk(), by: agentM, agent: "agent-m"}
			if row.edit != nil {
				row.edit(&c)
			}
			dir := t.TempDir()
			if c.damaged {
				if err := os.WriteFile(filepath.Join(dir, c.ask.ID), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			spends, err := OpenSpends(t.Context(), dir, epoch, quiet)
			if err != nil {
				t.Fatal(err)
			}
			j, err := New(Config{
				Tenant: tenant, Key: signerN(c.key), RelayKey: signerN(c.relay).PublicKey(), Hosted: c.hosted, Verifier: v,
				Heads: c.heads, Revocations: revokedIf(c.revoked), Spends: spends,
			})
			if err != nil {
				t.Fatal(err)
			}
			if c.spent != nil {
				if r, err := j.Judge(t.Context(), mustJob(t, *c.spent, c.by, c.agent), epoch); err != nil || r.Outcome != Issued {
					t.Fatalf("Judge of the first ask = %+v, %v", r, err)
				}
			}
			r, err := j.Judge(t.Context(), mustJob(t, c.ask, c.by, c.agent), epoch)
			if err != nil {
				t.Fatalf("Judge: %v", err)
			}
			sp, spent := spends.Spent(c.ask.ID)
			if row.want != pass {
				if r.Outcome != Refused || r.Refusal != row.want || r.Cert != nil {
					t.Fatalf("Judge = %v %v; want a refusal %v", r.Outcome, r.Refusal, row.want)
				}
				if spent != (c.spent != nil || c.damaged) {
					t.Errorf("a refused job left a spend")
				}
				return
			}
			if r.Outcome != Issued || r.Version != 1 || r.Hash != head.Hash() {
				t.Fatalf("Judge = %v %v at version %d; want a certificate under the head", r.Outcome, r.Refusal, r.Version)
			}
			cert, err := parseCert(r.Cert)
			if err != nil {
				t.Fatal(err)
			}
			if err := routinecert.Check(head.Doc(), tenant, c.ask, cert, epoch); err != nil {
				t.Errorf("routinecert.Check: %v", err)
			}
			payload := mustJob(t, c.ask, c.by, c.agent).GetAsk().GetPayload()
			if !spent || string(sp.Cert) != string(r.Cert) || sp.Digest != sha256.Sum256(payload) || sp.TS != c.ask.TS || sp.Issued != epoch.Unix() {
				t.Errorf("the spend = %+v, %v; want the certificate, the ask's digest and ts, and the issue time", sp, spent)
			}
		})
	}
}

func TestNewRefusesAConfigWithNoTenant(t *testing.T) {
	_, err := New(Config{
		Key: signerN(caKey), RelayKey: signerN(relayKey).PublicKey(), Verifier: newVerifier(t),
		Heads: fixedHeads{}, Revocations: revokedIf(false), Spends: openSpends(t),
	})
	if err == nil {
		t.Error("New of a config with no tenant = nil; want an error")
	}
}

func TestJudgeRepostsAStoredCertificateOnlyWhileTheHeadStillGivesIt(t *testing.T) {
	v := newVerifier(t)
	first := mustHead(t, v, headDoc())
	for _, row := range []struct {
		name    string
		edit    func(d *policydoc.Doc)
		revoked bool
		want    Outcome
		refusal ownerv1.Refusal
		at      time.Duration
	}{
		{"the same head", nil, false, Reposted, pass, 0},
		{"a retry after the ts has left the window", nil, false, Reposted, pass, 330 * time.Second},
		{"a record that revokes the agent since", nil, true, Refused, ownerv1.Refusal_REFUSAL_REVOKED, 0},
		{"a grant narrowed below the certificate's lifetime", func(d *policydoc.Doc) {
			d.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 300})
		}, false, Refused, ownerv1.Refusal_REFUSAL_SCOPE, 0},
		{"an agent whose from changed", func(d *policydoc.Doc) {
			d.Agents = entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(agentM), From: "192.0.2.4/31"}})
			d.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 1800})
		}, false, Refused, ownerv1.Refusal_REFUSAL_INVALID, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			spends := openSpends(t)
			var signed atomic.Int32
			j, err := newJudge(first, v, spends, false, &signed)
			if err != nil {
				t.Fatal(err)
			}
			job := mustJob(t, baseAsk(), agentM, "agent-m")
			issued, err := j.Judge(t.Context(), job, epoch)
			if err != nil || issued.Outcome != Issued {
				t.Fatalf("Judge under the first head = %+v, %v", issued, err)
			}
			later := first
			if row.edit != nil {
				d := headDoc()
				row.edit(&d)
				later = mustHead(t, v, d)
			}
			again, err := newJudge(later, v, spends, row.revoked, &signed)
			if err != nil {
				t.Fatal(err)
			}
			at := row.at
			if at == 0 {
				at = 200 * time.Second
			}
			r, err := again.Judge(t.Context(), job, epoch.Add(at))
			if err != nil {
				t.Fatalf("Judge of the retry: %v", err)
			}
			if r.Outcome != row.want || r.Refusal != row.refusal || signed.Load() != 1 {
				t.Fatalf("Judge of the retry = %v %v with %d signatures; want %v %v with 1", r.Outcome, r.Refusal, signed.Load(), row.want, row.refusal)
			}
			if row.want == Reposted && string(r.Cert) != string(issued.Cert) {
				t.Errorf("the repost is not the stored certificate")
			}
		})
	}
}

type lyingSigner struct{ ssh.Signer }

func (lyingSigner) PublicKey() ssh.PublicKey { return signerN(caKey).PublicKey() }

func (l lyingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return l.Signer.Sign(rand, data)
}

func TestJudgeSpendsNothingWhenItsOwnCertificateFailsItsCheck(t *testing.T) {
	v := newVerifier(t)
	spends := openSpends(t)
	j, err := New(Config{
		Tenant: tenant, Key: lyingSigner{signerN(strayKey)}, RelayKey: signerN(relayKey).PublicKey(), Verifier: v,
		Heads: fixedHeads{head: mustHead(t, v, headDoc()), ok: true}, Revocations: revokedIf(false), Spends: spends,
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := j.Judge(t.Context(), mustJob(t, baseAsk(), agentM, "agent-m"), epoch)
	if _, spent := spends.Spent(askID); err == nil || r.Cert != nil || spent {
		t.Fatalf("Judge = %+v, %v, spent %v; want an error, no certificate and no spend", r, err, spent)
	}
}

var (
	errDisk        = errors.New("the disk is full")
	errRevocations = errors.New("the revocation records cannot be read")
)

type failingSpends struct {
	Spends
	spend, prune error
}

func (f failingSpends) Spend(ctx context.Context, s Spend) error {
	if f.spend != nil {
		return f.spend
	}
	return f.Spends.Spend(ctx, s)
}

func (f failingSpends) Prune(ctx context.Context, now time.Time) error {
	if f.prune != nil {
		return f.prune
	}
	return f.Spends.Prune(ctx, now)
}

type failingRevocations struct{}

func (failingRevocations) Revoked(context.Context, policydoc.Doc, agentdoc.Ask, time.Time) (bool, error) {
	return false, errRevocations
}

type cannotVerify struct{}

func (cannotVerify) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, sshsig.ErrCannotVerify
}

func TestJudgeReturnsAnErrorAndNoCertificateWhenItCannotReachAVerdict(t *testing.T) {
	v := newVerifier(t)
	head := mustHead(t, v, headDoc())
	for _, row := range []struct {
		name string
		edit func(c *Config, s *SpendDir)
		want error
	}{
		{"a spend that does not reach the disk", func(c *Config, s *SpendDir) { c.Spends = failingSpends{Spends: s, spend: errDisk} }, errDisk},
		{"a prune that fails", func(c *Config, s *SpendDir) { c.Spends = failingSpends{Spends: s, prune: errDisk} }, errDisk},
		{"a revocation lookup that fails", func(c *Config, _ *SpendDir) { c.Revocations = failingRevocations{} }, errRevocations},
		{"a verifier that cannot run", func(c *Config, _ *SpendDir) { c.Verifier = cannotVerify{} }, sshsig.ErrCannotVerify},
	} {
		t.Run(row.name, func(t *testing.T) {
			spends := openSpends(t)
			c := Config{
				Tenant: tenant, Key: signerN(caKey), RelayKey: signerN(relayKey).PublicKey(), Verifier: v,
				Heads: fixedHeads{head: head, ok: true}, Revocations: revokedIf(false), Spends: spends,
			}
			row.edit(&c, spends)
			j, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			r, err := j.Judge(t.Context(), mustJob(t, baseAsk(), agentM, "agent-m"), epoch)
			if _, spent := spends.Spent(askID); !errors.Is(err, row.want) || r.Cert != nil || spent {
				t.Fatalf("Judge = %v with %d certificate bytes, %v, spent %v; want %v, no certificate and no spend", r.Outcome, len(r.Cert), err, spent, row.want)
			}
		})
	}
}

func TestJudgePrunesAtMostOnceAMinuteUnderItsLock(t *testing.T) {
	v := newVerifier(t)
	spends := openSpends(t)
	var signed atomic.Int32
	j, err := newJudge(mustHead(t, v, headDoc()), v, spends, false, &signed)
	if err != nil {
		t.Fatal(err)
	}
	ask := baseAsk()
	ask.ID = "ffffffffffffffffffffffffffffffff"
	job := mustJob(t, ask, agentM, "agent-m")
	judgeAt := func(after time.Duration) error {
		if r, err := j.Judge(t.Context(), job, epoch.Add(after)); err != nil || r.Cert == nil {
			return fmt.Errorf("Judge at +%v = %v %v, %w; want a certificate", after, r.Outcome, r.Refusal, err)
		}
		return nil
	}
	mustJudgeAt := func(after time.Duration) {
		t.Helper()
		if err := judgeAt(after); err != nil {
			t.Fatal(err)
		}
	}
	mustJudgeAt(0)
	old := epoch.Add(-time.Hour)
	if err := spends.Spend(t.Context(), spendAt(t, old, old)); err != nil {
		t.Fatal(err)
	}
	mustJudgeAt(59 * time.Second)
	if _, spent := spends.Spent(askID); !spent {
		t.Fatal("a judge 59 seconds after the last prune pruned")
	}
	mustJudgeAt(60 * time.Second)
	if _, spent := spends.Spent(askID); spent {
		t.Fatal("a judge 60 seconds after the last prune left a spend that is an hour old")
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			if err := judgeAt(time.Duration(120+60*i) * time.Second); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}
