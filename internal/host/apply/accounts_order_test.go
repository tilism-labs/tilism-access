package apply

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
)

// A step that only takes access away still changes what the live render's scan read, so retryRoles marks the applied
// document for Revoke ahead of it.
func TestRetryRolesMarksTheRenderStaleAheadOfATakeaway(t *testing.T) {
	r := newRig(t)
	r.enrol()
	r.accts.takes = []accounts.Step{{Kind: accounts.RemoveSudoers, Account: "deploy"}}
	must(t, r.pipeline().retryRoles(t.Context()))
	stale, err := r.store().Unrendered(t.Context())
	must(t, err)
	if !stale {
		t.Error("no unrendered marker after a run whose only step took access away; want the marker, so that Revoke renders again")
	}
}

func TestARevertBringsTheAccountsToTheConfirmedDocumentBeforeItRendersAndBackWhenItFails(t *testing.T) {
	v1Spec := docSpec{principals: ops, groups: []string{rootish}, vendor: true}
	v2Spec := docSpec{principals: []string{"ops", "dev"}, groups: []string{rootish}, vendor: true}
	for _, row := range []struct {
		name        string
		failRevert  bool
		applied     int
		groups      []string
		routineLine bool
	}{
		{name: "a revert that lands renders deploy in the group that reaches root", applied: 1, groups: []string{rootish}, routineLine: false},
		{name: "a revert that fails before its swap leaves the accounts at the applied document", failRevert: true, applied: 2, groups: nil, routineLine: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			v1 := r.roleDocBy(1, "", v1Spec)
			_, _, err := r.apply(Options{}, v1)
			must(t, err)
			if r.hasRoutineLine() {
				t.Fatal("the first document gives deploy a routine line, though it is in a group that reaches root")
			}
			v2 := r.roleDocBy(2, hash(v1), v2Spec)
			r.accts.noGroup[rootish] = true
			r.probe = loginprobe.ErrRefused
			r.onProbe = func() {
				if !r.hasRoutineLine() {
					t.Error("the later document gives deploy no routine line, though the host lacked the group when its step ran")
				}
				r.accts.noGroup = map[string]bool{}
				if row.failRevert {
					r.fail = "before-rename"
					r.onFail = func() { r.accts.noGroup[rootish] = true }
				}
			}
			_, _, _ = r.apply(Options{}, v2)
			if got := r.appliedOf(v1, v2); got != row.applied || !slices.Equal(r.accts.groups["deploy"], row.groups) || r.hasRoutineLine() != row.routineLine {
				t.Errorf("applied %d, groups of deploy %v, routine line %v; want applied %d, groups %v and routine line %v",
					got, r.accts.groups["deploy"], r.hasRoutineLine(), row.applied, row.groups, row.routineLine)
			}
		})
	}
}

func TestAMembershipThatRetryRolesAddsAfterThePublishIsRenderedAndTakesTheRoutineLineAway(t *testing.T) {
	for _, row := range []struct {
		name string
		run  func(r *rig) error
	}{
		{"a run with a body", func(r *rig) error { _, _, err := r.apply(Options{}); return err }},
		{"a timer run with no inbox and no body, as when its inbox cannot be opened", func(r *rig) error {
			_, err := r.pipeline().Run(r.t.Context(), Trigger{}, nil)
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			r.accts.noGroup[rootish] = true
			_, rep, err := r.apply(Options{}, r.roleDocBy(1, "", docSpec{principals: ops, groups: []string{rootish}, vendor: true}))
			must(t, err)
			if !said(rep.Dangers, "an account of the document is refused") || !r.hasRoutineLine() || len(r.accts.groups["deploy"]) != 0 {
				t.Fatalf("dangers %q, routine line %v, groups of deploy %v; want the group refused, deploy outside it and a routine line", rep.Dangers, r.hasRoutineLine(), r.accts.groups["deploy"])
			}
			r.accts.noGroup = map[string]bool{}
			must(t, row.run(r))
			if !slices.Equal(r.accts.groups["deploy"], []string{rootish}) || r.hasRoutineLine() {
				t.Errorf("groups of deploy %v, routine line %v; want deploy in %s and no routine line, since it reaches root now", r.accts.groups["deploy"], r.hasRoutineLine(), rootish)
			}
		})
	}
}

func TestAFirstDocumentThatFailsBeforeItsSwapKeepsNoMembershipsOrSudoRules(t *testing.T) {
	r := newRig(t)
	r.enrol()
	r.fail = "before-rename"
	_, _, err := r.apply(Options{}, r.roleDocBy(1, "", docSpec{principals: ops, sudo: []string{sudoTrue}, groups: []string{"extra"}}))
	if got := r.accts.gaveAt(-1); err == nil || got != "no account" || len(r.accts.groups) != 0 || r.appliedHash() != "" {
		t.Errorf("run = %v, last step %q, groups %v, applied %q; want an error, a step for no document, no groups and nothing applied", err, got, r.accts.groups, r.appliedHash())
	}
}

func TestACreatedAccountThatTheNameServiceCannotAnswerForStaysAndStopsNothing(t *testing.T) {
	r := newRig(t)
	r.enrol()
	must(t, r.store().SetAccounts(t.Context(), accounts.Record{Created: []string{"deploy"}}))
	r.accts.unread["deploy"] = true
	v1 := r.roleDocBy(1, "", docSpec{principals: ops, sudo: []string{sudoTrue}})
	_, rep, err := r.apply(Options{}, v1)
	must(t, err)
	rec, rerr := r.store().Accounts(t.Context())
	must(t, rerr)
	if got := r.appliedHash(); got != hash(v1) || !slices.Contains(rec.Created, "deploy") || !said(rep.Dangers, "name service cannot say whether the account deploy") ||
		r.accts.gaveAt(-1) != "sudo "+sudoTrue {
		t.Errorf("applied %q, created %v, last step %q, dangers %q; want the document applied, deploy kept, its step run and a danger line that names deploy",
			got, rec.Created, r.accts.gaveAt(-1), rep.Dangers)
	}
}
