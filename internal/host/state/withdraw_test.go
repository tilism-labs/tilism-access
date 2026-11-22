package state

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAWithdrawnFirstDocumentLeavesTheHostEnrolledWithNothingApplied(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.must(e.store.SetEnrolment(ctx, e.enrolment()))
	_, withdrawn := e.doc(1, e.a)
	for range 2 {
		e.must(e.open().Withdraw(ctx, withdrawn.Hash()))
	}
	next := e.open()
	if _, ok, err := next.Applied(ctx); ok || err != nil {
		t.Errorf("Applied = %v, %v; want nothing applied", ok, err)
	}
	if n, err := next.ThresholdFloor(ctx); n != 0 || err != nil {
		t.Errorf("ThresholdFloor = %d, %v; want 0", n, err)
	}
	for _, r := range []string{"TimeMark", "Accounts", "Staged", "ConfirmedHash"} {
		if err := reading(r)(e); err != nil {
			t.Errorf("%s after a withdraw: %v", r, err)
		}
	}
	later, laterDoc := e.docAfter(2, "", 1, e.a)
	e.must(e.open().RecordApplied(ctx, later, laterDoc, bundle.Step{}))
	if h, err := e.open().Replaced(ctx); err != nil || !slices.Equal(h, []string{withdrawn.Hash()}) {
		t.Errorf("Replaced = %v, %v; want only the withdrawn document", h, err)
	}
}
