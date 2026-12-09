//go:build unix

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type fakeCA struct {
	t                                     *testing.T
	pair                                  hostreport.CAKeys
	runs, exited, noFirstHead             bool
	installUnknown                        bool
	held                                  string
	keygenErr, startErr, pairErr, runsErr error
	uninstallErr                          error
	started                               CAStart
	calls                                 []string
}

func newFakeCA(t *testing.T) *fakeCA { return &fakeCA{t: t} }

func (f *fakeCA) Keygen(context.Context) (hostreport.CAKeys, error) {
	f.calls = append(f.calls, "keygen")
	if f.keygenErr != nil {
		return hostreport.CAKeys{}, f.keygenErr
	}
	if !f.pair.Held() {
		f.pair = newCAPair(f.t)
	}
	return f.pair, nil
}

func (f *fakeCA) Start(_ context.Context, s CAStart) error {
	f.calls = append(f.calls, "start")
	if f.startErr != nil {
		return f.startErr
	}
	f.started, f.runs, f.exited = s, !f.noFirstHead, f.noFirstHead
	return nil
}

func (f *fakeCA) Stop(context.Context) error {
	f.calls = append(f.calls, "stop")
	f.runs, f.exited = false, false
	return nil
}

func (f *fakeCA) Uninstall(context.Context) error {
	f.calls = append(f.calls, "uninstall")
	if f.uninstallErr != nil {
		return f.uninstallErr
	}
	f.pair, f.runs, f.exited = hostreport.CAKeys{}, false, false
	return nil
}

var errInstallUnknown = errors.New("tlmaccess-ca --installed: timed out")

func (f *fakeCA) Runs(context.Context) (CARun, error) {
	run := CARun{Installed: (f.runs || f.exited) && !f.installUnknown, State: "inactive"}
	switch {
	case f.runs:
		run.State = "active"
	case f.exited:
		run.State, run.Result = "failed", "exit-code"
	}
	return run, f.runsErr
}

func (f *fakeCA) PairThere(context.Context) (bool, error) {
	if f.pairErr != nil {
		return false, f.pairErr
	}
	return f.pair.Held(), nil
}

func (f *fakeCA) Held(context.Context) (string, bool, error) {
	if !f.runs || f.held == "" {
		return "", false, nil
	}
	return f.held, true, nil
}

func newCAPair(t *testing.T) hostreport.CAKeys {
	t.Helper()
	var keys [2]ssh.PublicKey
	for i := range keys {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i], err = ssh.NewPublicKey(&k.PublicKey)
		must(t, err)
	}
	return hostreport.CAKeys{Custody: hostreport.CustodyFile, Pub: keys[0], RelayPub: keys[1]}
}

func caPub(k hostreport.CAKeys) string {
	_, pub, _ := k.Lines()
	return pub
}

func naming(pub ssh.PublicKey) func(*bundle.Grants) {
	return func(g *bundle.Grants) { g.RoutineCA, g.RoutineCAOperator = keyLine(pub), names.OperatorCustomer }
}

func (r *rig) opened() *host {
	r.t.Helper()
	h, err := openHost(r.t.Context(), r.env(""))
	if err != nil {
		r.t.Fatal(err)
		return &host{}
	}
	return h
}

func (r *rig) steered() {
	r.t.Helper()
	h := r.opened()
	defer h.close()
	unlock, err := h.store.Lock(r.t.Context())
	must(r.t, err)
	defer func() { _ = unlock() }()
	h.steerCA(r.t.Context())
}

func TestEnrolMakesTheCAPairAndAnswersAndReportsIt(t *testing.T) {
	r := newRig(t)
	r.ca = newFakeCA(t)
	if code := r.run(anchor(t, testTenant), "enroll"); code != 0 {
		t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
	}
	got, err := r.answered()
	if err != nil || caPub(got.CA) != caPub(r.ca.pair) || !r.ca.pair.Held() {
		t.Fatalf("enroll answered ca_pub %q (%v), want the keygen's %q", caPub(got.CA), err, caPub(r.ca.pair))
	}
	rep, err := r.applied()
	if err != nil || rep.CAPub != caPub(r.ca.pair) {
		t.Errorf("the first applied report has ca_pub %q (%v), want the keygen's", rep.CAPub, err)
	}
}

func TestAKeygenThatFailsGivesNoPairItsNoticeAndABackoff(t *testing.T) {
	for _, row := range []struct {
		name   string
		err    error
		notice string
	}{
		{"a TPM that fails", errCATPM, hostreport.KindCAKeyTPM},
		{"an account that Tilism Access did not make", errCAAccount, hostreport.KindCAKeyAccount},
		{"a server that can't run a CA", errNoCA, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.ca = newFakeCA(t)
			r.ca.keygenErr = row.err
			if code := r.run(anchor(t, testTenant), "enroll"); code != 0 {
				t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
			}
			got, err := r.answered()
			if err != nil || got.CA.Held() {
				t.Fatalf("enroll answered a pair %v (%v), want none", got.CA.Held(), err)
			}
			rep, err := r.applied()
			if err != nil || caNoticeOf(rep).Kind != row.notice {
				t.Errorf("the report's CA notice is %+v (%v), want one of the kind %q", caNoticeOf(rep), err, row.notice)
			}
			r.ca.calls = nil
			r.steered()
			if want := row.notice == ""; slices.Contains(r.ca.calls, "keygen") != want {
				t.Errorf("a run within the backoff ran %v; want a keygen only for a server that recorded no backoff", r.ca.calls)
			}
		})
	}
}

func caNoticeOf(r hostreport.AppliedReport) hostreport.Refusal {
	for _, f := range r.Refused.All() {
		if hostreport.IsCAKind(f.Kind) {
			return f
		}
	}
	return hostreport.Refusal{}
}

func TestAJoinAndAnEnrolOfAnUnenrolledHostMakeAFreshPair(t *testing.T) {
	t.Run("a join", func(t *testing.T) {
		r := newRig(t)
		r.ca = newFakeCA(t)
		r.join.Hostname = func() (string, error) { return testServer, nil }
		var offered []string
		for range 2 {
			raw, err := prepareJoin(t.Context(), r.env(""), nil)
			must(t, err)
			var o struct {
				CAPub string `json:"ca_pub"`
			}
			must(t, json.Unmarshal(raw, &o))
			offered = append(offered, o.CAPub)
		}
		if offered[0] == "" || offered[0] == offered[1] || !slices.Equal(r.ca.calls, []string{"uninstall", "keygen", "uninstall", "keygen"}) {
			t.Errorf("2 joins offered %q after %v, want 2 different pairs, each made after the last was removed", offered, r.ca.calls)
		}
	})
	t.Run("an enrol of a host that holds no enrolment", func(t *testing.T) {
		r := newRig(t)
		r.ca = newFakeCA(t)
		r.enrolled(testTenant)
		old := caPub(r.ca.pair)
		must(t, os.Remove(r.path("state", "enrolment.json")))
		r.enrolled(testTenant)
		if got, err := r.answered(); err != nil || caPub(got.CA) == old || caPub(got.CA) != caPub(r.ca.pair) {
			t.Errorf("the enrol of a host with no enrolment answered %q (%v), want a pair other than the old one", caPub(got.CA), err)
		}
	})
	t.Run("a join whose old key files tlmaccess-ca can't remove", func(t *testing.T) {
		r := newRig(t)
		r.ca = newFakeCA(t)
		r.ca.pair, r.ca.uninstallErr = newCAPair(t), errNoCA
		r.join.Hostname = func() (string, error) { return testServer, nil }
		if _, err := prepareJoin(t.Context(), r.env(""), nil); err == nil || slices.Contains(r.ca.calls, "keygen") {
			t.Errorf("the join = %v after %v, want a refusal and no keygen, which would offer the old pair", err, r.ca.calls)
		}
	})
	t.Run("an enrol again of an enrolled host", func(t *testing.T) {
		r := newRig(t)
		r.ca = newFakeCA(t)
		r.enrolled(testTenant)
		old := caPub(r.ca.pair)
		if code := r.run(anchor(t, testTenant), "enroll", "--again"); code != 0 {
			t.Fatalf("enroll --again exited %d: %s", code, r.errOut.String())
		}
		if got, err := r.answered(); err != nil || caPub(got.CA) != old {
			t.Errorf("the enrol again answered %q (%v), want the pair that the host holds", caPub(got.CA), err)
		}
	})
}

func TestTheCARunsOnlyWhileTheAppliedDocumentNamesThisServersKey(t *testing.T) {
	for _, row := range []struct {
		name       string
		grants     func(own ssh.PublicKey) func(*bundle.Grants)
		before     bool
		rolledBack bool
		runsErr    error
		runs       bool
		calls      []string
	}{
		{"a document that names the server's key", naming, false, false, nil, true, []string{"start"}},
		{"a document that names the key of another", func(ssh.PublicKey) func(*bundle.Grants) { return naming(newCAPair(t).Pub) }, false, false, nil, false, nil},
		{"a document whose routine CA is the vendor's", func(own ssh.PublicKey) func(*bundle.Grants) {
			return func(g *bundle.Grants) { g.RoutineCA = keyLine(own) }
		}, false, false, nil, false, nil},
		{"a document that no longer names a CA that runs", func(ssh.PublicKey) func(*bundle.Grants) { return func(*bundle.Grants) {} }, true, false, nil, false, []string{"stop"}},
		{"a CA that runs as its document wants", naming, true, false, nil, true, nil},
		{"a rolled-back host whose document names the key", naming, true, true, nil, false, []string{"stop"}},
		{"a rolled-back host whose CA can't say whether it runs", naming, true, true, errors.New("tlmaccess-ca --installed: timed out"), false, []string{"stop"}},
		{"an installed CA whose unit systemd can't show", naming, true, false, errors.New("systemctl show: timed out"), true, nil},
		{"a CA that systemd says runs whose --installed can't answer", naming, true, false, errInstallUnknown, true, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.ca = newFakeCA(t)
			r.grants = func(g *bundle.Grants) { row.grants(r.ca.pair.Pub)(g) }
			r.withApplied()
			if row.rolledBack {
				must(t, r.store().RollBack(t.Context()))
			}
			r.ca.runs, r.ca.runsErr, r.ca.calls = row.before, row.runsErr, nil
			r.ca.installUnknown = errors.Is(row.runsErr, errInstallUnknown)
			if row.before {
				r.ca.held = caPub(r.ca.pair)
			}
			r.steered()
			if r.ca.runs != row.runs || !slices.Equal(r.ca.calls, row.calls) {
				t.Fatalf("the CA runs %v after %v, want %v after %v", r.ca.runs, r.ca.calls, row.runs, row.calls)
			}
			if s := r.ca.started; slices.Contains(row.calls, "start") && (s.CA != caPub(r.ca.pair) || s.Tenant != testTenant ||
				!slices.Equal(s.Anchor.Keys, []string{keyLine(pubKey(t, "admin"))}) || s.Server != testServer || s.Expires == 0) {
				t.Errorf("the start named %+v, want the server's pair, its tenant, and the document's admin key, server and expires", s)
			}
			if !r.ca.pair.Held() {
				t.Error("the step removed the pair, and only an uninstall does")
			}
		})
	}
}

func TestAStartThatFailsOrACAThatExitedIsCAStartUntilTheCARuns(t *testing.T) {
	for _, row := range []struct {
		name  string
		setup func(*fakeCA)
		why   string
		calls []string
	}{
		{"a start that fails", func(f *fakeCA) { f.startErr = errCAKeyLost }, errCAKeyLost.Error(), []string{"start"}},
		{"a CA that exited", func(f *fakeCA) { f.runs, f.exited = false, true }, "systemd says its unit stopped with the result exit-code", []string{"start"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.ca = newFakeCA(t)
			r.grants = func(g *bundle.Grants) { naming(r.ca.pair.Pub)(g) }
			r.withApplied()
			r.ca.calls = nil
			row.setup(r.ca)
			r.steered()
			rec, _, err := r.store().CAKeys(t.Context())
			if err != nil || rec.Fault != (hostreport.Refusal{Kind: hostreport.KindCAStart, Text: row.why}) || !slices.Equal(r.ca.calls, row.calls) {
				t.Fatalf("the step ran %v and recorded %+v (%v), want %v and a ca-start fault of %q", r.ca.calls, rec.Fault, err, row.calls, row.why)
			}
			r.ca.startErr = nil
			r.steered()
			if rec, _, err := r.store().CAKeys(t.Context()); err != nil || rec.Fault != (hostreport.Refusal{}) || !r.ca.runs {
				t.Errorf("once the CA runs the fault is %+v (%v) and the CA runs %v, want no fault and a CA", rec.Fault, err, r.ca.runs)
			}
		})
	}
}

func TestACAWhoseFirstHeadIsRefusedIsStartedAgainUnderCAStartOnEachRun(t *testing.T) {
	r := newRig(t)
	r.ca = newFakeCA(t)
	r.ca.noFirstHead = true
	r.grants = func(g *bundle.Grants) { naming(r.ca.pair.Pub)(g) }
	r.withApplied()
	r.ca.calls = nil
	r.steered()
	want := hostreport.Refusal{Kind: hostreport.KindCAStart, Text: "systemd says its unit stopped with the result exit-code"}
	for run := 2; run <= 3; run++ {
		r.steered()
		rec, _, err := r.store().CAKeys(t.Context())
		starts := len(slices.DeleteFunc(slices.Clone(r.ca.calls), func(c string) bool { return c != "start" }))
		if err != nil || rec.Fault != want || starts != run {
			t.Fatalf("run %d ran %v and recorded %+v (%v), want %d starts and the fault %+v", run, r.ca.calls, rec.Fault, err, run, want)
		}
	}
}

func TestACAThatExitedWhoseInstallCantAnswerKeepsItsCAStartNotice(t *testing.T) {
	r := newRig(t)
	r.ca = newFakeCA(t)
	r.grants = func(g *bundle.Grants) { naming(r.ca.pair.Pub)(g) }
	r.withApplied()
	r.ca.runs, r.ca.exited, r.ca.installUnknown, r.ca.runsErr, r.ca.calls = false, true, true, errInstallUnknown, nil
	r.steered()
	want := hostreport.Refusal{Kind: hostreport.KindCAStart, Text: "systemd says its unit stopped with the result exit-code"}
	if rec, _, err := r.store().CAKeys(t.Context()); err != nil || rec.Fault != want || !slices.Equal(r.ca.calls, []string{"start"}) {
		t.Errorf("the step ran %v and recorded %+v (%v), want a start and the fault %+v", r.ca.calls, rec.Fault, err, want)
	}
}

func TestTheReportSaysTheCASignsOnlyWhileItsHeldHeadNamesItsOwnKey(t *testing.T) {
	r := newRig(t)
	r.ca = newFakeCA(t)
	r.enrolled(testTenant)
	r.ca.runs = true
	for _, row := range []struct {
		name  string
		held  string
		signs bool
	}{
		{"no head yet", "", false},
		{"a head that names another key", caPub(newCAPair(t)), false},
		{"a head that names its own key", caPub(r.ca.pair), true},
	} {
		r.ca.held = row.held
		h := r.opened()
		if got := h.caReport(t.Context()); got.Signs != row.signs {
			t.Errorf("with %s, the report says the CA signs %v, want %v", row.name, got.Signs, row.signs)
		}
		h.close()
	}
}

func TestTheCAStartIsTheSpecThatTheCAReads(t *testing.T) {
	pair := newCAPair(t)
	custody, ca, relay := pair.Lines()
	sent := CAStart{CoordinatorURL: "https://c.example", CoordinatorPin: testPin, CoordinatorRoot: "PEM", Tenant: testTenant,
		Custody: custody, CA: ca, Relay: relay, Anchor: policydoc.Anchor{Keys: []string{keyLine(pubKey(t, "admin"))}, Threshold: 1},
		Expires: 1_800_000_000, Server: "ca1"}
	raw, err := json.Marshal(sent)
	must(t, err)
	got, err := cahost.ReadSpec(strings.NewReader(string(raw)))
	if err != nil || got.CoordinatorURL != sent.CoordinatorURL || got.CoordinatorPin != sent.CoordinatorPin ||
		got.CoordinatorRoot != sent.CoordinatorRoot || got.Tenant != sent.Tenant || got.Custody != sent.Custody || got.CA != ca ||
		got.Relay != relay || !slices.Equal(got.Anchor.Keys, sent.Anchor.Keys) || got.Anchor.Threshold != 1 ||
		got.Expires != sent.Expires || got.Server != sent.Server {
		t.Errorf("cahost.ReadSpec read %+v (%v) of %+v", got, err, sent)
	}
	if runner.CAStartStdinMax != cahost.MaxSpec {
		t.Errorf("the runner gives --start %d bytes, and the CA reads %d", runner.CAStartStdinMax, cahost.MaxSpec)
	}
}

func TestTheCAsExitCodesAreTheOnesApplyReads(t *testing.T) {
	if caNone != cahost.ExitNotInstalled {
		t.Errorf("caNone is %d, and tlmaccess-ca --installed exits %d for no CA", caNone, cahost.ExitNotInstalled)
	}
	if !errors.Is(caExitKinds[cahost.ExitKeyLost], errCAKeyLost) {
		t.Errorf("the lost-key code %d is %v, want errCAKeyLost", cahost.ExitKeyLost, caExitKinds[cahost.ExitKeyLost])
	}
}

func TestADamagedCARecordIsReadAsNoPair(t *testing.T) {
	r := newRig(t)
	r.ca = newFakeCA(t)
	r.enrolled(testTenant)
	r.write(r.path("state", "ca-keys.json"), `{"ca_custody":"tpm","ca_pub":"`+caPub(newCAPair(t))+`","ca_relay_pub":"`+caPub(newCAPair(t))+`","v":1}`)
	h := r.opened()
	defer h.close()
	if got := h.caReport(t.Context()); got.Pair.Held() {
		t.Errorf("a damaged record reports the pair %q", caPub(got.Pair))
	}
}

func TestARunningCAIsStartedAgainOnlyWhenTheSeedMovedOnBeforeItHeldAHead(t *testing.T) {
	for _, row := range []struct {
		name    string
		earlier bool
		head    bool
		calls   []string
	}{
		{name: "the seed that it was started with, and no head"},
		{name: "an earlier seed and no head", earlier: true, calls: []string{"start"}},
		{name: "an earlier seed and a head", earlier: true, head: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.ca = newFakeCA(t)
			r.grants = func(g *bundle.Grants) { naming(r.ca.pair.Pub)(g) }
			r.withApplied()
			r.steered()
			if !r.ca.runs {
				t.Fatalf("the first step ran %v and the CA does not run", r.ca.calls)
			}
			rec, _, err := r.store().CAKeys(t.Context())
			must(t, err)
			if row.earlier {
				rec.Started = "sha256:" + strings.Repeat("0", 64)
				must(t, r.store().SetCAKeys(t.Context(), rec))
			}
			if row.head {
				r.ca.held = caPub(r.ca.pair)
			}
			r.ca.calls = nil
			r.steered()
			if !slices.Equal(r.ca.calls, row.calls) {
				t.Errorf("the step ran %v, want %v", r.ca.calls, row.calls)
			}
		})
	}
}

func TestARecordWhoseKeyFilesAreGoneIsDroppedForANewPair(t *testing.T) {
	for _, row := range []struct {
		name    string
		pairErr error
		kept    bool
	}{
		{name: "key files that are gone"},
		{name: "key files that can't be told apart", pairErr: errors.New("permission denied"), kept: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.ca = newFakeCA(t)
			r.enrolled(testTenant)
			old := caPub(r.ca.pair)
			r.ca.pair, r.ca.pairErr, r.ca.calls = hostreport.CAKeys{}, row.pairErr, nil
			r.steered()
			rec, _, err := r.store().CAKeys(t.Context())
			must(t, err)
			if got := caPub(rec.Pair); (got == old) != row.kept || got == "" || slices.Contains(r.ca.calls, "keygen") == row.kept {
				t.Errorf("the record holds %q after %v, and held %q; want the old pair kept %v", got, r.ca.calls, old, row.kept)
			}
		})
	}
}

func TestTheCAKeyFilesAreTheCAsOwnLayout(t *testing.T) {
	l := calayout.DefaultLayout()
	base := filepath.Dir(l.StateDir)
	if got, want := CAKeyFiles(base), []string{l.CAKeyFile(), l.RelayKeyFile()}; !slices.Equal(got, want) {
		t.Errorf("CAKeyFiles = %q, want the layout's %q", got, want)
	}
	rel, err := filepath.Rel(base, l.Record)
	must(t, err)
	r := newRig(t)
	r.ca = newFakeCA(t)
	r.enrolled(testTenant)
	if _, err := os.Stat(r.path(strings.Split(rel, "/")...)); err != nil {
		t.Errorf("the layout's record %s is not where an enrol writes the pair: %v", rel, err)
	}
}

func TestNoCAModeRunsWhereSystemdIsNotTheInit(t *testing.T) {
	ca := RunnerCA{Systemd: func() (bool, error) { return false, nil }}
	if _, err := ca.Keygen(t.Context()); !errors.Is(err, errNoCA) {
		t.Errorf("Keygen = %v, want %v before any process", err, errNoCA)
	}
}

func TestRunsAnswersOnlyWhatTheCAAndSystemdSaid(t *testing.T) {
	exited := CARun{State: "failed", Result: "exit-code"}
	for _, row := range []struct {
		name                  string
		installedErr, showErr error
		systemdErr            error
		want                  CARun
		err                   bool
	}{
		{name: "--installed exits 3", installedErr: runnertest.Exit{Code: caNone}, want: exited},
		{name: "a server without tlmaccess-ca", installedErr: runner.ErrNotInstalled, want: exited},
		{name: "a show that fails", showErr: runnertest.Exit{Code: 1}, want: CARun{Installed: true}, err: true},
		{name: "a server that can't tell whether systemd runs", systemdErr: errors.New("/run/systemd/system: permission denied"), err: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			run := &runnertest.Fake{Have: map[string]bool{caBinary: true, "systemctl": true}, Script: func(c runner.Cmd) ([]byte, error) {
				if c.Name == caBinary {
					return nil, row.installedErr
				}
				return []byte("ActiveState=failed\nResult=exit-code\n"), row.showErr
			}}
			ca := RunnerCA{Run: run, Systemd: func() (bool, error) { return row.systemdErr == nil, row.systemdErr }}
			if got, err := ca.Runs(t.Context()); got != row.want || (err != nil) != row.err {
				t.Errorf("Runs = %+v, %v after %q; want %+v and an error %v", got, err, run.Log(), row.want, row.err)
			}
		})
	}
}

func TestApplysUninstallSaysItHoldsTheLockOnAnArgvThatTheAllowlistPins(t *testing.T) {
	run := &runnertest.Fake{Have: map[string]bool{caBinary: true}}
	ca := RunnerCA{Run: run, Systemd: func() (bool, error) { return true, nil }}
	if err := ca.Uninstall(t.Context()); err != nil || !strings.Contains(run.Log(), `"--uninstall" "--apply-holds-lock"`) {
		t.Errorf("Uninstall = %v and ran %q, want an uninstall under apply's lock", err, run.Log())
	}
}

func TestTheStatusFileIsReadOnlyWhenItIsTheCAsOwn(t *testing.T) {
	line := caPub(newCAPair(t))
	raw, err := json.Marshal(cacmd.Status{RoutineCA: line, Version: 3, V: 1})
	must(t, err)
	good := string(raw)
	for _, row := range []struct {
		name string
		text string
		link bool
		held bool
		err  bool
	}{
		{name: "no file"},
		{name: "the CA's file", text: good, held: true},
		{name: "a link to a file", text: good, link: true, err: true},
		{name: "a file over 4 KiB", text: good + strings.Repeat(" ", caStatusCap), err: true},
		{name: "a file that does not parse", text: good[1:], err: true},
		{name: "a file with bytes after its object", text: good + "{}", err: true},
		{name: "a file of another v", text: strings.Replace(good, `"v":1`, `"v":2`, 1), err: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "status.json")
			switch target := p; {
			case row.text == "":
			case row.link:
				target = p + ".real"
				must(t, os.Symlink(target, p))
				fallthrough
			default:
				must(t, os.WriteFile(target, []byte(row.text), 0o600))
			}
			got, held, err := RunnerCA{StatusFile: p}.Held(t.Context())
			if held != row.held || (err != nil) != row.err || (held && got != line) {
				t.Errorf("Held = %q, %v, %v; want held %v and an error %v", got, held, err, row.held, row.err)
			}
		})
	}
}
