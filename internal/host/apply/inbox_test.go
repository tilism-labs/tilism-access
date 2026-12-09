package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const build = "v1-test"

var syncConfig = spool.SyncConfig{CoordinatorPin: "pin", CoordinatorURL: "https://coordinator.example.com", Server: server,
	Tenant: "00000000-0000-4000-8000-000000000001"}

type inbox struct {
	t    *testing.T
	base string
	l    spool.Layout
}

func newInbox(t *testing.T) *inbox {
	t.Helper()
	b := &inbox{t: t, base: t.TempDir(), l: spool.Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()}}
	must(t, unix.Chmod(b.base, spool.BaseMode))
	for name, mode := range map[string]uint32{"inbox": spool.InboxMode, "outbox": spool.OutboxMode, "state": spool.StateMode} {
		must(t, os.Mkdir(filepath.Join(b.base, name), 0o700))
		must(t, unix.Chmod(filepath.Join(b.base, name), mode))
	}
	return b
}

func (b *inbox) put(k wire.Kind, objs ...verify.Signed) {
	b.t.Helper()
	for _, o := range objs {
		raw, err := wire.Encode(wire.Envelope{Build: build, Kind: k, Object: o.Raw, Sigs: o.Sigs})
		must(b.t, err)
		must(b.t, os.WriteFile(filepath.Join(b.base, "inbox", string(k)+"-"+bundle.RecordID(o.Raw)[7:23]), raw, 0o600))
	}
}

func (b *inbox) left() []string {
	b.t.Helper()
	entries, err := os.ReadDir(filepath.Join(b.base, "inbox"))
	must(b.t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (r *rig) walk(b *inbox) (pulled hostspool.Pulled, rep Report, err error) {
	r.t.Helper()
	p := r.pipeline()
	tr, err := hostspool.Open(b.base, b.l, build, verify.New(r.verifier, p.cfg.Store, p.cfg.Generations))
	must(r.t, err)
	defer tr.Close()
	defer func() {
		switch v := recover().(type) {
		case nil:
		case killed:
			err = errKilled(v)
		default:
			panic(v)
		}
	}()
	rep, err = p.Run(r.t.Context(), Trigger{Inbox: &Inbox{From: tr, Sync: syncConfig, Want: verify.Expect{Host: server}}, Begin: r.begin}, nil)
	return rep.Pulled, rep, err
}

func TestTheInboxStepAppliesDocumentsAndRendersEveryRecordItKeeps(t *testing.T) {
	widened := func(within time.Duration, reload error) func(*rig, docs) {
		return func(r *rig, d docs) {
			r.reload = reload
			_, _, err := r.apply(Options{ConfirmWithin: within}, d.wider)
			must(r.t, err)
		}
	}
	for _, c := range []struct {
		name    string
		open    func(*rig, docs)
		doc     bool
		fail    string
		applied func(docs) verify.Signed
		pulled  verify.Outcome
	}{
		{"a narrowing and a record in 1 batch", nil, true, "", narrower, verify.Accepted},
		{"a narrowing behind a widening that waits for its probe", widened(0, errors.New("the unit is masked")), true, "", wider, verify.Deferred},
		{"a narrowing behind the owner's window", widened(time.Hour, nil), true, "", wider, verify.Deferred},
		{"a record whose render fails before its swap, then a run with an empty inbox", nil, false, "file-written", first, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			if c.open != nil {
				c.open(r, d)
			}
			revoked := signer(t, "revoked").PublicKey()
			b := newInbox(t)
			b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin))
			if c.doc {
				narrow := d.narrower
				if c.open != nil {
					narrow = r.doc(3, hash(d.wider), nil, "ops")
				}
				b.put(wire.KindGrants, narrow)
			}
			r.fail = c.fail
			pulled, rep, err := r.walk(b)
			if c.fail != "" {
				if !errors.Is(err, errFailed) || r.listed(revoked) {
					t.Fatalf("the run whose render fails: %v, revoked listed %v; want its error and the record unrendered", err, r.listed(revoked))
				}
				r.fail = ""
				pulled, _, err = r.walk(b)
			}
			if c.doc && pulled.Grants[c.pulled] != 1 {
				t.Errorf("the grants verdicts %v; want the document at %v", pulled.Grants, c.pulled)
			}
			if err != nil || r.appliedHash() != hash(c.applied(d)) || !r.listed(revoked) || len(b.left()) != 0 {
				t.Errorf("after the inbox step: %v, applied %s, revoked listed %v, left %q; want %s applied, the record live and the inbox drained",
					err, r.appliedHash(), r.listed(revoked), b.left(), hash(c.applied(d)))
			}
			if c.open != nil {
				rec, _, err := r.pipeline().guard.Read(t.Context())
				named := slices.ContainsFunc(rep.Dangers, func(l string) bool {
					return strings.Contains(l, hash(d.wider)) && strings.Contains(l, "(1 in this run)")
				})
				if err != nil || !slices.Equal(rec.Unconfirmed, []string{hash(d.wider)}) || r.held().staged || !named {
					t.Errorf("after the deferral: %v, record names %v, staged %v, dangers %q; want only %s named, nothing staged and a line that names it and counts the document",
						err, rec.Unconfirmed, r.held().staged, rep.Dangers, hash(d.wider))
				}
			}
		})
	}
}

func failWrite(name string) func(*rig) {
	return func(r *rig) {
		r.reload = errSshd
		r.writeFail = func(path string) error {
			if filepath.Base(path) == name {
				return errFailed
			}
			return nil
		}
	}
}

func (r *rig) stagedWithRecord(next func(docs) verify.Signed, fault func(*rig)) (docs, ssh.PublicKey, Report) {
	r.t.Helper()
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(r.t, err)
	revoked := signer(r.t, "revoked").PublicKey()
	b := newInbox(r.t)
	b.put(wire.KindGrants, next(d))
	b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin))
	fault(r)
	_, rep, err := r.walk(b)
	if err == nil || r.recordCount() != 1 {
		r.t.Fatalf("run 1: %v, %d records; want its error and the record kept", err, r.recordCount())
	}
	return d, revoked, rep
}

func waitedOn(rep Report, d docs) bool {
	return slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, "the staged document "+hash(d.wider)+" is live") })
}

func TestRevokeWaitsWhileTheStagedDocumentIsLive(t *testing.T) {
	for _, c := range []struct {
		name    string
		fault   func(r *rig)
		live    bool
		refused bool
	}{
		{"a widening whose record fails to write readmit.json", failWrite("readmit.json"), true, true},
		{"a widening that fails at its stage", func(r *rig) {
			r.fail, r.onFail = "staged", func() { r.fail = "" }
		}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			d, revoked, rep := r.stagedWithRecord(wider, c.fault)
			if r.listed(revoked) == c.live {
				t.Errorf("run 1: revoked listed %v; want it listed only when no live stage held the render, so %v", r.listed(revoked), !c.live)
			}
			if waitedOn(rep, d) != c.live {
				t.Errorf("run 1 dangers %q; want the wait named %v", rep.Dangers, c.live)
			}
			r.writeFail, r.reload, r.probe = nil, nil, loginprobe.ErrRefused
			_, rep, err := r.walk(newInbox(t))
			if err != nil || r.appliedHash() != hash(d.first) || (len(rep.Refused) > 0) != c.refused || !r.listed(revoked) {
				t.Errorf("run 2: %v, applied %s, refused %v, revoked listed %v; want %s applied again, the widening refused %v and the record live",
					err, r.appliedHash(), rep.Refused, r.listed(revoked), hash(d.first), c.refused)
			}
		})
	}
}

func (r *rig) stageLeftLive(next func(docs) verify.Signed, fault func(*rig), applied func(docs) verify.Signed) (docs, ssh.PublicKey) {
	r.t.Helper()
	d, revoked, _ := r.stagedWithRecord(next, fault)
	if r.appliedHash() != hash(applied(d)) {
		r.t.Fatalf("run 1: applied %s; want %s", r.appliedHash(), hash(applied(d)))
	}
	r.writeFail, r.reload = nil, nil
	return d, revoked
}

func TestRevokeOnARolledBackHostRendersOnlyALiveDocumentThatTheStateKeeps(t *testing.T) {
	stage := func(next func(docs) verify.Signed, fault func(*rig), applied func(docs) verify.Signed) func(*rig) (string, ssh.PublicKey) {
		return func(r *rig) (string, ssh.PublicKey) {
			d, revoked := r.stageLeftLive(next, fault, applied)
			return hash(next(d)), revoked
		}
	}
	for _, c := range []struct {
		name    string
		host    func(r *rig) (live string, revoked ssh.PublicKey)
		renders bool
	}{
		{"a widening whose record fails to write readmit.json", stage(wider, failWrite("readmit.json"), wider), true},
		{"a widening whose record fails to write applied.json", stage(wider, failWrite("applied.json"), first), true},
		{"a narrowing whose record fails to write applied.json", stage(narrower, failWrite("applied.json"), first), true},
		{"an owner's revert of a widening cut after its swap", func(r *rig) (string, ssh.PublicKey) {
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(r.t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(r.t, err)
			rec, _, err := r.pipeline().guard.Read(r.t.Context())
			must(r.t, err)
			r.crash = "after-swap"
			if _, _, err := r.runWith(Trigger{RevertID: rec.ID}, Options{}); !errors.As(err, &errKilled{}) {
				r.t.Fatalf("the owner's revert: %v; want it killed after its swap", err)
			}
			r.crash = ""
			if r.appliedHash() != hash(d.wider) {
				r.t.Fatalf("after the cut revert: applied %s; want the widening %s still applied", r.appliedHash(), hash(d.wider))
			}
			revoked := signer(r.t, "revoked").PublicKey()
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
			return hash(d.first), revoked
		}, true},
		{"a generation of a document that is not applied, staged or confirmed", func(r *rig) (string, ssh.PublicKey) {
			d, revoked := r.stageLeftLive(wider, failWrite("applied.json"), first)
			p, ctx := r.pipeline(), r.t.Context()
			doc, _, err := p.cfg.Store.Applied(ctx)
			must(r.t, err)
			in, err := p.inputOf(ctx, doc)
			must(r.t, err)
			in.Revoked = bundle.Revoked{}
			_, err = p.cfg.Publisher.Publish(ctx, "other", hash(d.narrower), in)
			must(r.t, err)
			return hash(d.narrower), revoked
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			want, revoked := c.host(r)
			before, err := r.gens().Live()
			must(t, err)
			if doc, err := r.gens().LiveDocument(); err != nil || doc != want || r.listed(revoked) {
				t.Fatalf("before the rollback: live document %s (%v), revoked listed %v; want %s live and the record held", doc, err, r.listed(revoked), want)
			}
			r.foreignDropIn()
			rep, err := r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
			said := func(s string) bool {
				return slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, s) })
			}
			waited, unkept := said("the revocation records wait"), said("does not render the applied document")
			name, nerr := r.gens().Live()
			live, lerr := r.gens().LiveDocument()
			if !errors.Is(err, generation.ErrForeignDropIn) || r.listed(revoked) != c.renders || waited == c.renders || unkept == c.renders ||
				nerr != nil || lerr != nil || live != want || (name == before) == c.renders {
				t.Errorf("the rolled-back run: %v, revoked listed %v, dangers %q, live %s of document %s (%v, %v); want the pending rollback's error, "+
					"%s still live and the record rendered with it %v", err, r.listed(revoked), rep.Dangers, name, live, nerr, lerr, want, c.renders)
			}
		})
	}
}

func TestAnAgentRecordRefusedWithScopeIsAdmittedUnderTheFirstDocumentWhoseAgentHoldsTheKey(t *testing.T) {
	r := newRig(t)
	r.enrol()
	read := p384Signer("read")
	agentKey := signer(t, "agent laptop").PublicKey()
	withRead := func(g *bundle.Grants) { g.ReadKeys = bundle.NewList(line(read.PublicKey())) }
	first := r.doc(1, "", withRead, "ops")
	_, _, err := r.apply(Options{}, first)
	must(t, err)
	b := newInbox(t)
	b.put(wire.KindRevocation, r.record(bundle.KindRevokeAgent, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(agentKey)})}, read))
	pulled, _, err := r.walk(b)
	if err != nil || pulled.Records[verify.Refused] != 1 || r.listed(agentKey) {
		t.Fatalf("the record under a document with no such agent: %v, verdicts %v, listed %v; want it refused and not rendered", err, pulled.Records, r.listed(agentKey))
	}
	next := r.doc(2, hash(first), func(g *bundle.Grants) {
		withRead(g)
		agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "laptop", Value: bundle.Agent{Keys: bundle.NewList(line(agentKey))}})
		must(t, err)
		g.Agents = agents
	}, "ops")
	b.put(wire.KindGrants, next)
	if _, _, err := r.walk(b); err != nil || r.appliedHash() != hash(next) || !r.listed(agentKey) {
		t.Errorf("the document whose agent holds the key: %v, applied %s, listed %v; want it applied and the record admitted and live", err, r.appliedHash(), r.listed(agentKey))
	}
}

func TestTheInboxKeepsNoRecordPastTheSafetyNetAndSaysSo(t *testing.T) {
	r := newRig(t)
	r.enrol()
	in := r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "revoked").PublicKey())})}, r.admin)
	id := bundle.RecordID(in.Raw)
	p := r.pipeline()
	why := fmt.Errorf("%w: %w", verify.ErrSafetyNet, bundle.ErrCap)
	err := errors.Join(inboxSink{p: p}.Records(t.Context(), []verify.Signed{in}, []verify.RecordVerdict{{Verdict: verify.Verdict{Outcome: verify.Refused, Reason: why}}})...)
	if dangers := p.report.Dangers; err != nil || len(dangers) != 1 || !strings.Contains(dangers[0], id) || r.kept(id) != nil {
		t.Errorf("a record past the net: %v, dangers %q, kept %v; want 1 danger line that names %s and nothing stored", err, dangers, r.kept(id) != nil, id)
	}
}

func TestARunThatIsRunBudgetOldPublishesItsFirstDocumentAndDefersTheNext(t *testing.T) {
	for _, c := range []struct {
		name string
		age  func(r *rig)
	}{
		{"the clock passes the budget after the first document", func(r *rig) {
			r.onPoint = func(point string) {
				if point == "recorded" {
					r.clock = r.clock.Add(RunBudget)
				}
			}
		}},
		{"the clock is past the budget before the inbox step", func(r *rig) {
			r.begin = func(context.Context) { r.clock = r.clock.Add(RunBudget) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			second := r.doc(2, hash(d.first), nil, "ops", "dev")
			third := r.doc(3, hash(second), func(g *bundle.Grants) { g.Expires++ }, "ops", "dev")
			b := newInbox(t)
			b.put(wire.KindGrants, second, third)
			c.age(r)
			pulled, rep, err := r.walk(b)
			must(t, err)
			if r.appliedHash() != hash(second) || pulled.Grants[verify.Deferred] != 1 || linesWith(rep.Dangers, ErrRunBudget.Error()) != 1 {
				t.Errorf("after the run: applied %s, verdicts %v, dangers %q; want the second applied, the third deferred and 1 line of the budget",
					r.appliedHash(), pulled.Grants, rep.Dangers)
			}
			r.onPoint, r.begin = nil, nil
			b.put(wire.KindGrants, third)
			if _, _, err := r.walk(b); err != nil || r.appliedHash() != hash(third) {
				t.Errorf("the next run: %v, applied %s; want the third applied", err, r.appliedHash())
			}
		})
	}
}
