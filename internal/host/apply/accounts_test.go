package apply

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	sudoTrue = "/usr/bin/true"
	sudoID   = "/usr/bin/id"
)

const rootish = "rootish"

type fakeAccounts struct {
	have    map[string]bool
	groups  map[string][]string
	unread  map[string]bool
	noGroup map[string]bool
	wants   []accounts.Want
	script  func(accounts.Want) (refused []error, err error)
	// takes are the steps that take access away, which Apply runs first and which run whether or not before failed.
	takes      []accounts.Step
	lost       []string
	failCreate bool
}

func newFakeAccounts() *fakeAccounts {
	return &fakeAccounts{have: map[string]bool{}, groups: map[string][]string{}, unread: map[string]bool{}, noGroup: map[string]bool{}}
}

func (f *fakeAccounts) Apply(_ context.Context, w accounts.Want, _ accounts.Record, before func(accounts.Step) error) (accounts.Result, error) {
	f.wants = append(f.wants, w)
	res := accounts.Result{Lost: f.lost}
	if f.script != nil {
		var err error
		if res.Refused, err = f.script(w); err != nil {
			return res, err
		}
	}
	var failed []error
	for _, step := range f.takes {
		if err := before(step); err != nil {
			failed = append(failed, err)
		}
		res.Ran = append(res.Ran, step)
	}
	if len(failed) > 0 {
		return res, errors.Join(failed...)
	}
	held := f.groups
	f.groups = map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(w.Accounts)) {
		if !f.have[name] {
			step := accounts.Step{Kind: accounts.CreateAccount, Account: name}
			if err := before(step); err != nil {
				return res, err
			}
			if f.failCreate {
				return res, errors.New("useradd failed")
			}
			f.have[name] = true
			res.Ran = append(res.Ran, step)
		}
		for _, g := range w.Accounts[name].Groups {
			switch {
			case f.noGroup[g]:
				res.Refused = append(res.Refused, fmt.Errorf("%w: %s wants %s", accounts.ErrNoGroup, name, g))
				continue
			case !slices.Contains(held[name], g):
				step := accounts.Step{Kind: accounts.AddToGroup, Account: name, Group: g}
				if err := before(step); err != nil {
					return res, err
				}
				res.Ran = append(res.Ran, step)
			}
			f.groups[name] = append(f.groups[name], g)
		}
	}
	return res, nil
}

func (f *fakeAccounts) Gone(_ context.Context, rec accounts.Record) (gone, unread []string, err error) {
	for _, name := range rec.Created {
		switch {
		case f.unread[name]:
			unread = append(unread, name)
		case !f.have[name]:
			gone = append(gone, name)
		}
	}
	return gone, unread, nil
}

// scanner is the rig's scan. A rig whose scan hangs waits for the context to end and then counts every account, as
// rootreach.Env.Scan does.
type scanner struct{ r *rig }

func (s scanner) Scan(ctx context.Context, users []string, _ rootreach.RoleSudo) (rootreach.Result, error) {
	if s.r.onScan != nil {
		s.r.onScan()
	}
	if s.r.scanHangs {
		<-ctx.Done()
		res := rootreach.Result{Cut: true}
		for _, u := range users {
			res.Seeds = append(res.Seeds, names.Seed{Account: u, Reason: "the scan did not finish"})
		}
		return res, nil
	}
	res := s.r.scan
	res.Seeds = slices.Clone(res.Seeds)
	for _, u := range users {
		if slices.Contains(s.r.accts.groups[u], rootish) {
			res.Seeds = append(res.Seeds, names.Seed{Account: u, Reason: "it is in a group that reaches root"})
		}
	}
	return res, s.r.scanErr
}

func gave(w accounts.Want) string {
	a, ok := w.Accounts["deploy"]
	if !ok {
		return "no account"
	}
	return "sudo " + strings.Join(slices.Sorted(slices.Values(a.Sudo)), ",")
}

func (f *fakeAccounts) gaveAt(n int) string {
	if n < 0 {
		n += len(f.wants)
	}
	if n < 0 || n >= len(f.wants) {
		return "no step"
	}
	return gave(f.wants[n])
}

func answerFor(cmd string, lacking bool, refused []error, err error) func(accounts.Want) ([]error, error) {
	return func(w accounts.Want) ([]error, error) {
		if slices.Contains(w.Accounts["deploy"].Sudo, cmd) != lacking {
			return refused, err
		}
		return nil, nil
	}
}

type docSpec struct {
	principals []string
	sudo       []string
	groups     []string
	noRole     bool
	vendor     bool
	later      int64
	delegate   ssh.Signer
}

const delegationName = "ci"

var ops = []string{"ops"}

func (r *rig) routineCA() string { return line(signer(r.t, "routine ca").PublicKey()) }

func (r *rig) roleDocBy(version uint64, previous string, s docSpec) verify.Signed {
	return r.doc(version, previous, func(g *bundle.Grants) {
		if !s.noRole {
			roles, err := bundle.NewEntries(bundle.Entry[bundle.AccessRole]{Name: "deploy", Value: bundle.AccessRole{Account: "deploy", Groups: bundle.NewList(s.groups...), Sudo: bundle.NewList(s.sudo...)}})
			must(r.t, err)
			g.Roles = roles
		}
		deploy := bundle.Account{AdminPrincipals: principals(s.principals...), RoutinePrincipals: bundle.NewList("rt@" + server)}
		if s.delegate != nil {
			dels, err := bundle.NewEntries(delegation(delegationName, s.delegate))
			must(r.t, err)
			g.Delegations = dels
			deploy.Bounded = bundle.NewList(bundle.Line{CA: delegationName, Principal: "ci@" + server})
		}
		acc, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "deploy", Value: deploy})
		must(r.t, err)
		g.Accounts, g.RoutineCA = acc, r.routineCA()
		g.Expires += s.later
		if !s.vendor {
			g.RoutineCAOperator = "customer"
		}
	})
}

func (r *rig) appliedOf(v1, v2 verify.Signed) int {
	switch h := r.appliedHash(); {
	case h == "":
		return 0
	case h == hash(v2):
		return 2
	case v1.Raw != nil && h == hash(v1):
		return 1
	}
	return -1
}

func (r *rig) hasRoutineLine() bool {
	ca, err := base64.StdEncoding.DecodeString(strings.Fields(r.routineCA())[1])
	must(r.t, err)
	return strings.Contains(r.held().keys, base64.StdEncoding.EncodeToString(ca))
}

func said(dangers []string, text string) bool {
	return text == "" || slices.ContainsFunc(dangers, func(d string) bool { return strings.Contains(d, text) })
}

func TestPublishMakesTheDocumentsAccountsBeforeItsRenderAndKeepsTheAppliedOnesOnAFailure(t *testing.T) {
	boom := errors.New("useradd failed")
	refusal := fmt.Errorf("%w: deploy wants www", accounts.ErrNoGroup)
	narrow, wide := docSpec{principals: ops, sudo: []string{sudoTrue}}, docSpec{principals: ops, sudo: []string{sudoTrue, sudoID}}
	for _, row := range []struct {
		name       string
		v1         *docSpec
		v2         docSpec
		within     time.Duration
		fail       string
		script     func(accounts.Want) ([]error, error)
		lost       []string
		applied    int
		last       string
		wantErr    bool
		wantDanger string
	}{
		{name: "the render of a first document reads the accounts that its step made", v2: narrow, applied: 2},
		{name: "a widening that fails before its swap", v1: &narrow, v2: wide, fail: "before-rename", applied: 1, last: "sudo " + sudoTrue, wantErr: true},
		{name: "a widening whose step fails", v1: &narrow, v2: wide, script: answerFor(sudoID, false, nil, boom), applied: 1, last: "sudo " + sudoTrue, wantErr: true},
		{name: "a narrowing whose step fails", v1: &wide, v2: narrow, script: answerFor(sudoID, true, nil, boom), applied: 2,
			wantDanger: "the narrowing lands all the same"},
		{name: "a widening that the plan refuses an account of", v1: &narrow, v2: wide, within: 5 * time.Minute, script: answerFor(sudoID, false, []error{refusal}, nil),
			applied: 2, wantDanger: "an account of the document is refused"},
		{name: "a narrowing that takes back the memberships of an account that the host lacks", v1: &wide, v2: narrow, lost: []string{"gone"}, applied: 2,
			wantDanger: "the account gone that Tilism Access added to groups is not on this host any more"},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			var v1 verify.Signed
			previous, version := "", uint64(1)
			if row.v1 != nil {
				v1 = r.roleDocBy(1, "", *row.v1)
				_, _, err := r.apply(Options{}, v1)
				must(t, err)
				previous, version = hash(v1), 2
			}
			v2 := r.roleDocBy(version, previous, row.v2)
			r.accts.script, r.fail, r.accts.wants, r.accts.lost = row.script, row.fail, nil, row.lost
			_, rep, err := r.apply(Options{ConfirmWithin: row.within}, v2)
			h := r.held()
			if got := r.appliedOf(v1, v2); (err != nil) != row.wantErr || got != row.applied || h.staged ||
				row.last != "" && r.accts.gaveAt(-1) != row.last || r.hasRoutineLine() != (got != 0) || !said(rep.Dangers, row.wantDanger) {
				t.Errorf("run = %v; applied %d, staged %v, last step %q, routine line %v, dangers %q; want an error: %v, applied %d, unstaged, last %q, a routine line of the applied document, a danger with %q",
					err, got, h.staged, r.accts.gaveAt(-1), r.hasRoutineLine(), rep.Dangers, row.wantErr, row.applied, row.last, row.wantDanger)
			}
		})
	}
}

func TestTheAccountsFollowTheAppliedDocumentAfterARevertAWithdrawOrACrash(t *testing.T) {
	narrow, wide := docSpec{principals: ops, sudo: []string{sudoTrue}}, docSpec{principals: ops, sudo: []string{sudoTrue, sudoID}}
	for _, row := range []struct {
		name    string
		v1      *docSpec
		v2      docSpec
		probe   error
		crash   string
		script  func(accounts.Want) ([]error, error)
		applied int
		first   string
		last    string
		created bool
		danger  string
	}{
		{name: "a revert that lands in the run", v1: &narrow, v2: wide, probe: loginprobe.ErrRefused, applied: 1, last: "sudo " + sudoTrue},
		{name: "a withdraw of a first document", v2: wide, probe: loginprobe.ErrRefused, applied: 0, last: "no account", created: true},
		{name: "a crash after the document's step, and the next run", v1: &narrow, v2: wide, crash: "accounts", applied: 1, first: "sudo " + sudoTrue},
		{name: "a prologue step that fails while a narrowing waits", v1: &wide, v2: narrow, script: answerFor(sudoID, false, nil, errors.New("useradd failed")),
			applied: 2, danger: "the accounts are not brought to the applied document"},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			var v1 verify.Signed
			previous, version := "", uint64(1)
			if row.v1 != nil {
				v1 = r.roleDocBy(1, "", *row.v1)
				_, _, err := r.apply(Options{}, v1)
				must(t, err)
				previous, version = hash(v1), 2
			}
			v2 := r.roleDocBy(version, previous, row.v2)
			r.accts.script, r.probe, r.crash, r.accts.wants = row.script, row.probe, row.crash, nil
			_, rep, _ := r.apply(Options{}, v2)
			if row.crash != "" {
				r.crash, r.accts.wants = "", nil
				_, rep, _ = r.apply(Options{})
			}
			rec, err := r.store().Accounts(t.Context())
			must(t, err)
			if got := r.appliedOf(v1, v2); got != row.applied || row.first != "" && r.accts.gaveAt(0) != row.first || row.last != "" && r.accts.gaveAt(-1) != row.last ||
				row.created && !slices.Contains(rec.Created, "deploy") || !said(rep.Dangers, row.danger) {
				t.Errorf("applied %d, first step %q, last step %q, created %v, dangers %q; want applied %d, first %q, last %q, created %v and a danger with %q",
					got, r.accts.gaveAt(0), r.accts.gaveAt(-1), rec.Created, rep.Dangers, row.applied, row.first, row.last, row.created, row.danger)
			}
		})
	}
}

func TestAnAccountThatTheHostLacksIsForgottenAndNoThirdPartyInheritsItsRoutineLine(t *testing.T) {
	r := newRig(t)
	r.enrol()
	must(t, r.store().SetAccounts(t.Context(), accounts.Record{Created: []string{"deploy"}}))
	v1 := r.roleDocBy(1, "", docSpec{principals: ops, noRole: true})
	_, _, err := r.apply(Options{}, v1)
	must(t, err)
	r.accts.have["deploy"] = true
	_, _, err = r.apply(Options{}, r.roleDocBy(2, hash(v1), docSpec{principals: []string{"ops", "dev"}, noRole: true}))
	must(t, err)
	rec, rerr := r.store().Accounts(t.Context())
	must(t, rerr)
	if r.hasRoutineLine() || slices.Contains(rec.Created, "deploy") {
		t.Errorf("routine line %v, record %v; want no routine line for an account that Tilism Access did not make, and a record without it", r.hasRoutineLine(), rec.Created)
	}
}

func TestACreationThatFailedAndLeftNoAccountGetsNoRoutineLineInTheSameRun(t *testing.T) {
	narrow, wide := docSpec{principals: ops, sudo: []string{sudoTrue}}, docSpec{principals: ops, sudo: []string{sudoTrue, sudoID}}
	r := newRig(t)
	r.enrol()
	v1 := r.roleDocBy(1, "", wide)
	_, _, err := r.apply(Options{}, v1)
	must(t, err)
	delete(r.accts.have, "deploy")
	r.accts.failCreate = true
	v2 := r.roleDocBy(2, hash(v1), narrow)
	_, rep, err := r.apply(Options{}, v2)
	must(t, err)
	rec, rerr := r.store().Accounts(t.Context())
	must(t, rerr)
	if got := r.appliedOf(v1, v2); got != 2 || r.hasRoutineLine() || slices.Contains(rec.Created, "deploy") || !said(rep.Dangers, "the narrowing lands all the same") {
		t.Errorf("applied %d, routine line %v, created %v, dangers %q; want the narrowing applied, no routine line, deploy out of the record and a danger line",
			got, r.hasRoutineLine(), rec.Created, rep.Dangers)
	}
}

func TestARunWhoseAccountStepFailsOnAToolsDeadlineStillRevokes(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	revoked := signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
	must(t, r.store().MarkUnrendered(t.Context()))
	r.accts.script = func(accounts.Want) ([]error, error) {
		return nil, fmt.Errorf("useradd ran past its bound: %w", context.DeadlineExceeded)
	}

	rep, err := r.pipeline().Run(t.Context(), Trigger{}, func(context.Context) error { return nil })
	if err != nil || !r.listed(revoked) || !said(rep.Dangers, context.DeadlineExceeded.Error()) {
		t.Errorf("run %v, revoked key listed %v, dangers %v; want the key in the live KRL and a danger line for the account step's deadline",
			err, r.listed(revoked), rep.Dangers)
	}
}
