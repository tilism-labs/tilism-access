package apply

import (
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
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type docs struct{ first, wider, wider2, narrower verify.Signed }

func (r *rig) docs() docs {
	first := r.doc(1, "", nil, "ops", "dev")
	h := bundle.RecordID(first.Raw)
	wider := r.doc(2, h, nil, "ops", "dev", "qa")
	return docs{first, wider, r.doc(3, bundle.RecordID(wider.Raw), nil, "ops", "dev", "qa", "ci"), r.doc(2, h, nil, "ops")}
}

func first(d docs) verify.Signed    { return d.first }
func wider(d docs) verify.Signed    { return d.wider }
func wider2(d docs) verify.Signed   { return d.wider2 }
func narrower(d docs) verify.Signed { return d.narrower }

func hash(s verify.Signed) string { return bundle.RecordID(s.Raw) }

func TestAPublishWidensUnlessEveryLineWasLiveAndNoRevocationLifted(t *testing.T) {
	r := newRig(t)
	revoked, bot, rekeyed := signer(t, "revoked").PublicKey(), signer(t, "bot").PublicKey(), signer(t, "rekeyed").PublicKey()
	inFor := func(agent, revoke ssh.PublicKey, accounts ...string) render.Input {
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
		var recs []bundle.Stored
		if revoke != nil {
			_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "server:" + server, TS: 1,
				Add: bundle.NewList(bundle.Target{Key: line(revoke)})})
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
	in := func(revoke ssh.PublicKey, accounts ...string) render.Input { return inFor(bot, revoke, accounts...) }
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
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, err := widens(c.prev, c.next); err != nil || got != c.want {
				t.Errorf("widens = %v, %v; want %v", got, err, c.want)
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
		fresh   bool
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
		{"a widening that the probe refuses", false, 0, wider, 0, loginprobe.ErrRefused, first, false, false, true, ""},
		{"a narrowing that the probe refuses", false, 0, narrower, 0, loginprobe.ErrRefused, narrower, true, false, false, "only narrows"},
		{"a first document that the probe refuses", true, 0, first, 0, loginprobe.ErrRefused, nil, false, false, false, "withdrawn"},
		{"a first document with a window", true, 0, first, time.Hour, nil, first, true, false, false, "--confirm-within is ignored"},
		{"a widening that the probe passes", false, 0, wider, 0, nil, wider, true, false, false, ""},
		{"a widening that the probe cannot judge", false, 0, wider, 0, inconclusive, wider, true, false, false, "could not judge"},
		{"a widening with the owner's window", false, 0, wider, time.Hour, nil, wider, true, true, false, ""},
		{"a widening while the owner's change waits", false, time.Hour, wider2, 0, nil, wider2, true, true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			if !c.fresh {
				_, _, err := r.apply(Options{}, d.first)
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

func TestAHostCertificateIsServedOnlyWhenItChecks(t *testing.T) {
	r := newRig(t)
	r.enrol()
	other := signer(t, "other admin")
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
	r.enrol()
	other := signer(t, "other admin")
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

func TestApplyOutsideRunIsRefused(t *testing.T) {
	r := newRig(t)
	if _, err := r.pipeline().Apply(t.Context(), r.docs().first, Options{}); !errors.Is(err, ErrNotLocked) {
		t.Errorf("Apply outside Run = %v, want ErrNotLocked", err)
	}
}
