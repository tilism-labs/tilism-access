package state

import (
	"context"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
)

// Ledger is the only writer of accounts.json outside [Store.SetAccounts]. An account and a membership are written down
// before the step that makes them runs, and a membership leaves the record only after its removal ran, so a crash never
// loses one. A Ledger is for one goroutine and one account step.
type Ledger struct {
	ctx   context.Context
	store *Store
	rec   accounts.Record
	steps []accounts.Step
}

func (s *Store) Ledger(ctx context.Context) (*Ledger, error) {
	rec, err := s.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	return &Ledger{ctx: ctx, store: s, rec: rec}, nil
}

func (l *Ledger) Record() accounts.Record { return l.rec }

func (l *Ledger) Forget(lost []string) error {
	return l.change(func(r *accounts.Record) bool { return r.Forget(lost) })
}

// Before writes down s ahead of its run, so a failed write stops the run ahead of the step. It is the `before` of Apply
// and of EnsureProbeAccount.
func (l *Ledger) Before(s accounts.Step) error {
	l.steps = append(l.steps, s)
	return l.change(func(r *accounts.Record) bool { return r.Before(s) })
}

// Done writes down what the run did, once: ran is the steps that ran to the end. A removal that ran leaves the record,
// and an account whose creation did not run is forgotten, since the name may now be someone else's account.
func (l *Ledger) Done(ran []accounts.Step) error {
	seen := l.steps
	l.steps = nil
	return l.change(func(r *accounts.Record) bool {
		changed := false
		for _, s := range ran {
			changed = r.Ran(s) || changed
		}
		var lost []string
		for _, s := range seen {
			if s.Kind == accounts.CreateAccount && !slices.Contains(ran, s) {
				lost = append(lost, s.Account)
			}
		}
		return r.Forget(lost) || changed
	})
}

// change applies edit to a copy of the record, and keeps the copy only once it is written, so that the ledger never holds
// what the disk lacks. Record's methods leave the backing arrays of the copy that they started from alone.
func (l *Ledger) change(edit func(*accounts.Record) bool) error {
	next := l.rec
	if !edit(&next) {
		return nil
	}
	if err := l.store.SetAccounts(l.ctx, next); err != nil {
		return err
	}
	l.rec = next
	return nil
}
