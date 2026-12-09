package apply

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type docs struct{ first, wider, wider2, narrower, mixed, routineFirst, endsLater verify.Signed }

func (r *rig) docs() docs {
	first := r.doc(1, "", nil, "ops", "dev")
	h := bundle.RecordID(first.Raw)
	wider := r.doc(2, h, nil, "ops", "dev", "qa")
	routine := docSpec{principals: ops, sudo: []string{sudoTrue}}
	routined := r.roleDocBy(1, "", routine)
	routine.later = 1
	return docs{first, wider, r.doc(3, bundle.RecordID(wider.Raw), nil, "ops", "dev", "qa", "ci"), r.doc(2, h, nil, "ops"), r.doc(2, h, nil, "ops", "qa"),
		routined, r.roleDocBy(2, hash(routined), routine)}
}

func first(d docs) verify.Signed        { return d.first }
func wider(d docs) verify.Signed        { return d.wider }
func wider2(d docs) verify.Signed       { return d.wider2 }
func narrower(d docs) verify.Signed     { return d.narrower }
func mixed(d docs) verify.Signed        { return d.mixed }
func routineFirst(d docs) verify.Signed { return d.routineFirst }
func endsLater(d docs) verify.Signed    { return d.endsLater }

func hash(s verify.Signed) string { return bundle.RecordID(s.Raw) }

func TestAPublishWidensUnlessEveryLineWasLiveAndNoRevocationLifted(t *testing.T) {
	r := newRig(t)
	revoked, bot, rekeyed := signer(t, "revoked").PublicKey(), signer(t, "bot").PublicKey(), signer(t, "rekeyed").PublicKey()
	inWith := func(agent ssh.PublicKey, edit func(*bundle.Grants), add []bundle.Target, accounts ...string) render.Input {
		entries := make([]bundle.Entry[bundle.Account], len(accounts))
		for i, a := range accounts {
			name, list, _ := strings.Cut(a, ":")
			entries[i] = bundle.Entry[bundle.Account]{Name: name, Value: bundle.Account{AdminPrincipals: principals(strings.Split(list, ",")...)}}
		}
		acc, err := bundle.NewEntries(entries...)
		must(t, err)
		agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "bot", Value: bundle.Agent{Keys: bundle.NewList(line(agent))}})
		must(t, err)
		g := bundle.Grants{Tenant: tenant, Server: server, Version: 1, Expires: nowUnix + 86400, AdminKeys: bundle.NewList(line(r.admin.PublicKey())), AdminThreshold: 1, Accounts: acc, Agents: agents}
		if edit != nil {
			edit(&g)
		}
		var recs []bundle.Stored
		if len(add) > 0 {
			_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "server:" + server, TS: 1,
				Add: bundle.NewList(add...)})
			must(t, err)
			recs = []bundle.Stored{{ID: bundle.RecordID(raw), Namespace: bundle.NamespaceRevokeOwner, Signers: []ssh.PublicKey{r.admin.PublicKey()},
				Load: func() ([]byte, error) { return raw, nil }}}
		}
		seq := func(yield func(bundle.Stored, error) bool) {
			for _, s := range recs {
				if !yield(s, nil) {
					return
				}
			}
		}
		rev, err := bundle.RevokeFrom(g, seq, time.Unix(nowUnix, 0))
		must(t, err)
		return render.Input{Grants: g, Revoked: rev, Now: time.Unix(nowUnix, 0), Zone: time.UTC}
	}
	inFor := func(agent, revoke ssh.PublicKey, accounts ...string) render.Input {
		var add []bundle.Target
		if revoke != nil {
			add = []bundle.Target{{Key: line(revoke)}}
		}
		return inWith(agent, nil, add, accounts...)
	}
	in := func(revoke ssh.PublicKey, accounts ...string) render.Input { return inFor(bot, revoke, accounts...) }
	ca := p384Signer("delegation").PublicKey()
	delegated := func(g *bundle.Grants) {
		d, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "dev", Value: bundle.Delegation{Keys: bundle.NewList(line(ca)), Quorum: 1,
			Expires: nowUnix + 86400, Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("cert")}}})
		must(t, err)
		g.Delegations = d
	}
	readKey := func(g *bundle.Grants) { g.ReadKeys = bundle.NewList(line(ca)) }
	serial := []bundle.Target{{CA: line(ca), Serial: 5}}
	userKeys := func(in render.Input) render.Input { in.Static = []string{".ssh/authorized_keys"}; return in }
	for _, c := range []struct {
		name       string
		prev, next render.Input
		want       bool
	}{
		{"the same document", in(nil, "deploy:ops,dev"), in(nil, "deploy:ops,dev"), false},
		{"a principal more", in(nil, "deploy:ops"), in(nil, "deploy:ops,dev"), true},
		{"a principal fewer", in(nil, "deploy:ops,dev"), in(nil, "deploy:ops"), false},
		{"an account more", in(nil, "deploy:ops"), in(nil, "deploy:ops", "web:ops"), true},
		{"a revocation added", in(nil, "deploy:ops"), in(revoked, "deploy:ops"), false},
		{"a revocation lifted", in(revoked, "deploy:ops"), in(nil, "deploy:ops"), true},
		{"a revocation that takes an agent added", in(nil, "deploy:ops"), in(bot, "deploy:ops"), false},
		{"an agent that the record took gets a key that it does not name", in(bot, "deploy:ops"), inFor(rekeyed, bot, "deploy:ops"), true},
		{"a delegation dropped with a serial revoked under its CA, whose certificates can no longer log in", inWith(bot, delegated, serial, "deploy:ops"),
			inWith(bot, nil, serial, "deploy:ops"), false},
		{"a serial lifted under a CA that the next document still holds in another role", inWith(bot, delegated, serial, "deploy:ops"),
			inWith(bot, readKey, nil, "deploy:ops"), true},
		{"a delegation dropped with a serial revoked under its CA on a host whose users' key files can still trust it",
			userKeys(inWith(bot, delegated, serial, "deploy:ops")), userKeys(inWith(bot, nil, serial, "deploy:ops")), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			was, err := widenRender(c.prev)
			must(t, err)
			now, err := widenRender(c.next)
			must(t, err)
			if got := widens(was, now, c.next.Grants, c.next.Strict()); got != c.want {
				t.Errorf("widens = %v; want %v", got, c.want)
			}
		})
	}
}

func (r *rig) roleDoc(version uint64, previous string, sudo ...string) verify.Signed {
	return r.doc(version, previous, func(g *bundle.Grants) {
		roles, err := bundle.NewEntries(bundle.Entry[bundle.AccessRole]{Name: "deploy", Value: bundle.AccessRole{Account: "deploy", Sudo: bundle.NewList(sudo...)}})
		must(r.t, err)
		g.Roles = roles
	}, "ops")
}

func TestADocumentThatChangesOnlyARoleIsArmedWhenItAddsAndNotWhenItRemoves(t *testing.T) {
	for _, c := range []struct {
		name  string
		sudo  []string
		armed bool
	}{
		{"a sudo command more", []string{"/usr/bin/true", "/usr/bin/id"}, true},
		{"a sudo command fewer", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			v1 := r.roleDoc(1, "", "/usr/bin/true")
			_, _, err := r.apply(Options{}, v1)
			must(t, err)
			out, _, err := r.apply(Options{ConfirmWithin: 5 * time.Minute}, r.roleDoc(2, hash(v1), c.sudo...))
			must(t, err)
			if !out.Applied || out.Armed != c.armed {
				t.Errorf("outcome %+v; want applied, armed %v", out, c.armed)
			}
		})
	}
}

func TestNewRefusesAConfigWithNoFamilyOrNoAccountStep(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*Config)
	}{
		{"no family", func(c *Config) { c.Family = rootgroups.Unknown }},
		{"a family with no list", func(c *Config) { c.Family = "plan9" }},
		{"no account step", func(c *Config) { c.Accounts = nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg := newRig(t).config()
			row.change(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrBadConfig) {
				t.Errorf("New = %v; want ErrBadConfig", err)
			}
		})
	}
}

func TestTheLoginProbeRevertsWithdrawsKeepsOrConfirmsByWhatThePublishWas(t *testing.T) {
	inconclusive := errors.Join(loginprobe.ErrInconclusive, errors.New("the socket broke"))
	for _, c := range []struct {
		name    string
		before  func(docs) verify.Signed
		owner   time.Duration
		doc     func(docs) verify.Signed
		within  time.Duration
		probe   error
		applied func(docs) verify.Signed
		live    bool
		armed   bool
		refused bool
		danger  string
	}{
		{"a widening that the probe refuses", first, 0, wider, 0, loginprobe.ErrRefused, first, false, false, true, ""},
		{"a narrowing that the probe refuses", first, 0, narrower, 0, loginprobe.ErrRefused, narrower, true, false, false, "not armed, so it stays"},
		{"a widening that also narrows, which the probe refuses", first, 0, mixed, 0, loginprobe.ErrRefused, mixed, true, false, false, "not armed, so it stays"},
		{"a document that only ends later, which the probe refuses", routineFirst, 0, endsLater, 0, loginprobe.ErrRefused, endsLater, true, false, false, "not armed, so it stays"},
		{"a first document that the probe refuses", nil, 0, first, 0, loginprobe.ErrRefused, nil, false, false, false, "withdrawn"},
		{"a first document with a window", nil, 0, first, time.Hour, nil, first, true, false, false, "--confirm-within is ignored"},
		{"a widening that the probe passes", first, 0, wider, 0, nil, wider, true, false, false, ""},
		{"a widening that the probe cannot judge", first, 0, wider, 0, inconclusive, wider, true, false, false, "could not judge"},
		{"a widening with the owner's window", first, 0, wider, time.Hour, nil, wider, true, true, false, ""},
		{"a widening while the owner's change waits", first, time.Hour, wider2, 0, nil, wider2, true, true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			if c.before != nil {
				_, _, err := r.apply(Options{}, c.before(d))
				must(t, err)
			}
			if c.owner != 0 {
				_, _, err := r.apply(Options{ConfirmWithin: c.owner}, d.wider)
				must(t, err)
			}
			r.probe = c.probe
			out, rep, err := r.apply(Options{ConfirmWithin: c.within}, c.doc(d))
			must(t, err)
			want := ""
			if c.applied != nil {
				want = hash(c.applied(d))
			}
			h := r.held()
			if h.applied != want || out.Applied != c.live || out.Armed != c.armed || h.record != c.armed || (len(rep.Refused) > 0) != c.refused {
				t.Errorf("outcome %+v, refused %v, host %+v; want %s applied, live %v, armed %v, refused %v", out, rep.Refused, h, want, c.live, c.armed, c.refused)
			}
			said := slices.ContainsFunc(rep.Dangers, func(l string) bool { return c.danger != "" && strings.Contains(l, c.danger) })
			if (c.danger == "" && len(rep.Dangers) > 0) || (c.danger != "" && !said) {
				t.Errorf("dangers %q; want a line that says %q, or none for \"\"", rep.Dangers, c.danger)
			}
		})
	}
}

func TestAFirstDocumentAfterAWithdrawLinksTheDropInAgain(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	r.probe = loginprobe.ErrRefused
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	if r.linked() || r.appliedHash() != "" {
		t.Fatalf("after the withdraw: linked %v, applied %q; want neither", r.linked(), r.appliedHash())
	}
	r.probe = nil
	again := r.doc(1, "", nil, "ops")
	_, _, err = r.apply(Options{}, again)
	must(t, err)
	if h := r.held(); !r.linked() || h.applied != hash(again) || !slices.Equal(h.replaced, []string{hash(d.first)}) {
		t.Errorf("after the next first document: linked %v, host %+v; want it linked, applied and not listed", r.linked(), h)
	}
}

func TestTheLockoutChecksRefuseAFirstDocumentAndAWideningAndNeverANarrowing(t *testing.T) {
	for _, c := range []struct {
		name    string
		before  bool
		doc     func(docs) verify.Signed
		refused bool
	}{
		{"a first document", false, first, true},
		{"a widening", true, wider, true},
		{"a narrowing", true, narrower, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			want := ""
			if c.before {
				_, _, err := r.apply(Options{}, d.first)
				must(t, err)
				want = hash(d.first)
			}
			script := r.fake.Script
			r.fake.Script = func(cmd runner.Cmd) ([]byte, error) {
				out, err := script(cmd)
				if cmd.Name == "sshd" && cmd.Args[0] == "-T" {
					out = append([]byte("allowusers someone-else\n"), out...)
				}
				return out, err
			}
			_, _, err := r.apply(Options{}, c.doc(d))
			if !c.refused {
				want = hash(c.doc(d))
			}
			if errors.Is(err, lockout.ErrRefused) != c.refused || (err != nil) != c.refused || r.appliedHash() != want {
				t.Errorf("apply = %v, applied %q; want refused %v and %q applied", err, r.appliedHash(), c.refused, want)
			}
		})
	}
}

func TestTheWatchdogRunRevertsItsChangeBeforeTheDeadlineUnlessConfirmed(t *testing.T) {
	for _, c := range []struct {
		name     string
		id       func(id string) string
		confirm  bool
		reverted bool
	}{
		{"the watchdog of the change", func(id string) string { return id }, false, true},
		{"the watchdog of another change", func(string) string { return "AAAAAAAAAAAAAAAAAAAAAAAAAA" }, false, false},
		{"the watchdog of a change that was confirmed", func(id string) string { return id }, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			rec, waits, err := r.pipeline().guard.Read(t.Context())
			if err != nil || !waits {
				t.Fatalf("no change waits: %v", err)
			}
			if c.confirm {
				p := r.pipeline()
				_, err := p.Run(t.Context(), Trigger{}, p.confirm)
				must(t, err)
			}
			_, rep, err := r.runWith(Trigger{RevertID: c.id(rec.ID)}, Options{})
			must(t, err)
			if (len(rep.Refused) > 0) != c.reverted || (r.held().applied == hash(d.first)) != c.reverted {
				t.Errorf("refused %v, applied %s; want a revert %v", rep.Refused, r.held().applied, c.reverted)
			}
		})
	}
}

func TestAWindowWhoseWallClockPassedItsSpanWhileItsBootClockDidNotIsKept(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	r.shift(time.Hour+time.Second, 10*time.Second)
	_, rep, err := r.apply(Options{})
	if h := r.held(); err != nil || h.applied != hash(d.wider) || !h.record || len(rep.Refused) != 0 {
		t.Errorf("the run: %v, host %+v, refused %v; want the window kept", err, h, rep.Refused)
	}
}

func TestAnArmWhoseBootCannotBeReadIsRevertedInItsOwnRun(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	r.bootErr = errors.New("the boot ID cannot be read")
	_, rep, err := r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
	if h := r.held(); err != nil || h.applied != hash(d.first) || h.record || !slices.Equal(rep.Refused, []string{hash(d.wider)}) {
		t.Errorf("the arming run: %v, host %+v, refused %v; want the window reverted before the run ends", err, h, rep.Refused)
	}
}

func TestAWindowThatCannotBeReadOrTimedHoldsOffNoNarrowing(t *testing.T) {
	record := func(r *rig) string { return filepath.Join(r.stateDir, revert.RecordName) }
	confirmed := func(r *rig) string { return filepath.Join(r.stateDir, state.ConfirmedName) }
	garbage := func(r *rig) { must(r.t, os.WriteFile(record(r), []byte("not a record"), 0o600)) }
	crashed := func(r *rig) { must(r.t, os.Rename(confirmed(r), confirmed(r)+".set-aside-CRASHED")) }
	directory := func(r *rig) {
		must(r.t, os.Remove(record(r)))
		must(r.t, os.Mkdir(record(r), 0o700))
	}
	writable := func(r *rig) { must(r.t, os.Chmod(record(r), 0o622)) } //nolint:gosec // G302: a record that someone other than root can change
	readable := func(r *rig) {
		files, err := filepath.Glob(record(r) + "*")
		must(r.t, err)
		for _, f := range files {
			must(r.t, os.Chmod(f, 0o600))
		}
	}
	afterWider := func(r *rig, d docs) verify.Signed { return r.doc(3, hash(d.wider), nil, "ops") }
	setAside := func(r *rig) string { return "its files are set aside as " + confirmed(r) }
	recordAside := func(r *rig) string { return "its files are set aside as " + record(r) }
	unmoved := func(*rig) string { return "setting its files aside failed" }
	for _, c := range []struct {
		name       string
		fault      func(*rig)
		renameFail string
		stop       string
		repair     func(*rig)
		next       func(*rig, docs) verify.Signed
		danger     func(*rig) string
	}{
		{"a record that does not decode", garbage, "", "", nil, afterWider, setAside},
		{"a record whose read fails", directory, "", "", nil, afterWider, setAside},
		{"a record that reads again once set aside", writable, "", "", readable, afterWider, setAside},
		{"a record whose confirmed.json does not move", garbage, state.ConfirmedName, "", nil, afterWider, unmoved},
		{"a record whose confirmed.json moved before a crash", crashed, "", "", nil, afterWider, recordAside},
		{"a record left by a failed move that reads again after a narrowing", writable, state.ConfirmedName, "", readable, afterWider, unmoved},
		{"a record left by a failed move that reads again after a narrowing went live unrecorded", writable, state.ConfirmedName, "published", readable, afterWider, unmoved},
		{"a boot clock that cannot be read", func(r *rig) { r.bootErr = errors.New("the boot ID cannot be read") }, "", "", nil,
			func(_ *rig, d docs) verify.Signed { return d.narrower }, func(*rig) string { return "the boot clock cannot be read" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			d := r.armed(time.Hour)
			revoked := signer(t, "revoked").PublicKey()
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
			next := c.next(r, d)
			c.fault(r)
			r.renameFail, r.fail = c.renameFail, c.stop
			p := r.pipeline()
			rep, err := p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
				_, aerr := p.Apply(ctx, next, Options{})
				return errors.Join(aerr, p.Revoke(ctx))
			})
			named := slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, c.danger(r)) })
			h := r.held()
			landed := err == nil && h.applied == hash(next) && !h.staged && r.listed(revoked)
			if c.stop != "" {
				landed = errors.Is(err, errFailed) && h.applied == hash(d.wider) && h.staged
			}
			if !landed || !named {
				t.Fatalf("the run: %v, host %+v, revoked listed %v, dangers %q; want %s applied with nothing staged and the revocation live, or staged over %s when the run stops at %q, and a line naming %q",
					err, h, r.listed(revoked), rep.Dangers, hash(next), hash(d.wider), c.stop, c.danger(r))
			}
			r.renameFail, r.fail = "", ""
			if c.repair != nil {
				c.repair(r)
			}
			r.shift(time.Hour+time.Second, time.Hour+time.Second)
			_, rep, err = r.apply(Options{})
			if h := r.held(); err != nil || h.applied != hash(next) || h.record || h.confirmed || len(rep.Refused) != 0 {
				t.Errorf("the run past the window: %v, host %+v, refused %v; want %s kept with no record and nothing reverted", err, h, rep.Refused, hash(next))
			}
		})
	}
}

func TestAWideningThatAlsoNarrowsWaitsBehindTheOwnersWindow(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	mixed := r.doc(3, hash(d.wider), nil, "ops", "qa", "ci")
	out, _, err := r.apply(Options{}, mixed)
	if h := r.held(); err != nil || h.applied != hash(d.wider) || !h.record || !errors.Is(out.Verdict.Reason, ErrConfirmWaits) {
		t.Errorf("the run: %v, host %+v, document %+v; want %s applied under its record and the document Deferred with ErrConfirmWaits",
			err, h, out.Verdict, hash(d.wider))
	}
}

func TestAWideningInARunThatCouldNotSetItsRecordAsideHoldsOffTheNarrowingAfterIt(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	must(t, os.WriteFile(filepath.Join(r.stateDir, revert.RecordName), []byte("not a record"), 0o600))
	r.renameFail = state.ConfirmedName
	narrowing := r.doc(4, hash(d.wider2), nil, "ops")
	p := r.pipeline()
	var out Outcome
	_, err := p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
		if _, err := p.Apply(ctx, d.wider2, Options{ConfirmWithin: time.Hour}); err != nil {
			return err
		}
		var err error
		out, err = p.Apply(ctx, narrowing, Options{})
		return err
	})
	if h := r.held(); err != nil || h.applied != hash(d.wider2) || !h.record || !errors.Is(out.Verdict.Reason, ErrConfirmWaits) {
		t.Errorf("the run: %v, host %+v, narrowing %+v; want %s applied under its own record and the narrowing Deferred with ErrConfirmWaits",
			err, h, out.Verdict, hash(d.wider2))
	}
}

func TestAHostCertificateIsServedOnlyWhenItChecks(t *testing.T) {
	r := newRig(t)
	other := signer(t, "other admin")
	r.admins = []ssh.Signer{r.admin, other}
	r.enrol()
	stranger := signer(t, "stranger")
	type certKey struct{ by, of ssh.Signer }
	certs := map[certKey]string{}
	certOf := func(by, of ssh.Signer) string {
		k := certKey{by, of}
		if _, ok := certs[k]; !ok {
			c := &ssh.Certificate{Key: of.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"s1.example.test"},
				ValidAfter: nowUnix - 60, ValidBefore: nowUnix + 86400}
			must(t, c.SignCert(rand.Reader, by))
			certs[k] = line(c)
		}
		return certs[k]
	}
	cert := func(by ssh.Signer) string { return certOf(by, r.hostKey) }
	both := func(g *bundle.Grants) {
		g.AdminKeys = bundle.NewList(line(r.admin.PublicKey()), line(other.PublicKey()))
		g.HostCert = cert(other)
	}
	_, _, err := r.apply(Options{}, r.doc(1, "", both, "ops"))
	must(t, err)
	p := r.pipeline()
	p.mark = time.Unix(nowUnix, 0)
	grants := func(keys []ssh.Signer, own string, keep bool) bundle.Grants {
		lines := make([]string, len(keys))
		for i, k := range keys {
			lines[i] = line(k.PublicKey())
		}
		return bundle.Grants{Tenant: tenant, Server: server, AdminKeys: bundle.NewList(lines...), AdminThreshold: 1, HostCert: own, HostCertKeep: keep}
	}
	for _, c := range []struct {
		name   string
		g      bundle.Grants
		want   string
		danger string
	}{
		{"the document's own, by its admin key", grants([]ssh.Signer{r.admin}, cert(r.admin), false), cert(r.admin), ""},
		{"the document's own, by a key it does not hold, is replaced by the live one that still checks",
			grants([]ssh.Signer{r.admin, other}, cert(stranger), false), cert(other), "signed by a key that is not an admin key), so the one served before is kept"},
		{"the document's own, for another host key, is replaced by the live one that still checks",
			grants([]ssh.Signer{r.admin, other}, certOf(r.admin, other), false), cert(other), "certifies another key than this host's), so the one served before is kept"},
		{"the document's own, by a key it does not hold, serves none and says nothing of a kept one when the live one no longer checks",
			grants([]ssh.Signer{r.admin}, cert(stranger), false), "", ""},
		{"no certificate of its own and none kept is none, even when the live one still checks",
			grants([]ssh.Signer{r.admin, other}, "", false), "", ""},
		{"the kept one, by a key the document holds", grants([]ssh.Signer{r.admin, other}, "", true), cert(other), ""},
		{"the kept one, by a key the document no longer holds", grants([]ssh.Signer{r.admin}, "", true), "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p.report.Dangers = nil
			got := p.hostCert(c.g)
			if want := map[bool]string{true: c.want + "\n"}[c.want != ""]; string(got) != want ||
				!said(p.report.Dangers, c.danger) || (c.danger == "") != (len(p.report.Dangers) == 0) {
				t.Errorf("hostCert = %q, dangers %q; want %q and a danger line that says %q, or none for \"\"", got, p.report.Dangers, want, c.danger)
			}
		})
	}
}

func TestHealWhenTheLiveLinkIsBrokenServesNoHostCertificateAndSaysWhy(t *testing.T) {
	r := newRig(t)
	other := signer(t, "other admin")
	r.admins = []ssh.Signer{r.admin, other}
	r.enrol()
	c := &ssh.Certificate{Key: r.hostKey.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"s1.example.test"},
		ValidAfter: nowUnix - 60, ValidBefore: nowUnix + 86400}
	must(t, c.SignCert(rand.Reader, other))
	both := func(g *bundle.Grants) {
		g.AdminKeys = bundle.NewList(line(r.admin.PublicKey()), line(other.PublicKey()))
	}
	first := r.doc(1, "", func(g *bundle.Grants) { both(g); g.HostCert = line(c) }, "ops")
	keep := r.doc(2, bundle.RecordID(first.Raw), func(g *bundle.Grants) { both(g); g.HostCertKeep = true }, "ops")
	for _, doc := range []verify.Signed{first, keep} {
		_, _, err := r.apply(Options{}, doc)
		must(t, err)
	}
	gens := r.gens()
	if _, ok, err := gens.LiveFile(render.HostCertFile, maxHostCert); err != nil || !ok {
		t.Fatalf("the live generation serves a certificate: %v, %v; want one", err, ok)
	}
	link := filepath.Join(r.storeDir, "current")
	must(t, os.Remove(link))
	must(t, os.Symlink("gen/gone", link))
	_, rep, err := r.apply(Options{})
	_, served, readErr := gens.LiveFile(render.HostCertFile, maxHostCert)
	if err != nil || gens.Integrity() != nil || served || readErr != nil || !said(rep.Dangers, "certificate of the live generation cannot be read") {
		t.Errorf("run %v, integrity %v, a certificate served %v (%v), dangers %q; want a healed generation that serves none and a danger line that says why",
			err, gens.Integrity(), served, readErr, rep.Dangers)
	}
}

func TestAnAccountThatTheScanFindsReachingRootGetsNoRoutineLine(t *testing.T) {
	r := newRig(t)
	r.enrol()
	must(t, r.store().SetAccounts(t.Context(), accounts.Record{Created: []string{"deploy"}}))
	r.accts.have["deploy"] = true
	r.scan = rootreach.Result{Seeds: []names.Seed{{Account: "deploy", Reason: "it is in a group that reaches root"}}}
	ca := signer(t, "routine ca").PublicKey()
	routine := func(g *bundle.Grants) {
		acc, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{AdminPrincipals: principals("ops"),
			RoutinePrincipals: bundle.NewList("rt@" + server)}})
		must(t, err)
		g.RoutineCA, g.Accounts = line(ca), acc
	}
	_, rep, err := r.apply(Options{}, r.doc(1, "", routine))
	must(t, err)
	h := r.held()
	said := slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, "reaches root") })
	if h.applied == "" || strings.Contains(h.keys, base64.StdEncoding.EncodeToString(ca.Marshal())) || !said {
		t.Errorf("keys of deploy %q, dangers %q; want no line of the routine CA and a danger line that says why", h.keys, rep.Dangers)
	}
}

func TestARunMakesSshdsDirectoryOnceAndAFailureToIsDangerAndNeverAStop(t *testing.T) {
	for _, row := range []struct {
		name   string
		fail   error
		danger bool
	}{
		{"the directory is made", nil, false},
		{"the directory cannot be made", errors.New("read-only file system"), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			r.privsep = row.fail
			_, rep, err := r.apply(Options{})
			said := slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, "privilege separation directory") })
			if err != nil || r.privsepRuns != 1 || said != row.danger {
				t.Errorf("run = %v, made the directory %d times, danger said %v (%q); want no error, 1 time and danger %v", err, r.privsepRuns, said, rep.Dangers, row.danger)
			}
		})
	}
}

func TestARunWhoseTimeMarkCannotBeWrittenStillEndsARevokedSessionAtTheStoredMark(t *testing.T) {
	const day = 24 * 3600
	for _, c := range []struct {
		name  string
		lapse bool
		ended int
	}{
		{"a key that a record revoked", false, 1},
		{"a certificate whose ID an entry names that lapsed more than 7 days before the stored mark", true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			var target bundle.Target
			if c.lapse {
				cert := &ssh.Certificate{Key: signer(t, "ops").PublicKey(), KeyId: "ops-1", Serial: 5, CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"},
					ValidBefore: uint64(nowUnix + 30*day)}
				must(t, cert.SignCert(rand.Reader, r.admin))
				r.login, r.authFile = cert, true
				target = bundle.Target{CA: line(r.admin.PublicKey()), ID: cert.KeyId, NotAfter: nowUnix + 3600}
				must(t, r.store().SetTimeMark(t.Context(), uint64(nowUnix+8*day)))
			} else {
				r.login = signer(t, "revoked").PublicKey()
				target = bundle.Target{Key: line(r.login)}
			}
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(target)}, r.admin)
			r.clock = time.Unix(nowUnix+9*day, 0)
			r.failMarkWrites()
			rep, err := r.pipeline().Run(t.Context(), Trigger{}, nil)
			stopped := slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, "time mark could not be set") })
			if !errors.Is(err, errFailed) || rep.Ended != c.ended || !stopped {
				t.Errorf("the run: %v, %d sessions ended, dangers %q; want the mark's failure, %d sessions ended and a line that the run went no further",
					err, rep.Ended, rep.Dangers, c.ended)
			}
		})
	}
}

func TestApplyOutsideRunIsRefused(t *testing.T) {
	r := newRig(t)
	if _, err := r.pipeline().Apply(t.Context(), r.docs().first, Options{}); !errors.Is(err, ErrNotLocked) {
		t.Errorf("Apply outside Run = %v, want ErrNotLocked", err)
	}
}
