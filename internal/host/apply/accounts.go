package apply

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type Accounts interface {
	// Apply brings the host to w and calls before ahead of each step. A failure of before stops the steps that give access,
	// and a step that takes access away runs all the same.
	Apply(ctx context.Context, w accounts.Want, rec accounts.Record, before func(accounts.Step) error) (accounts.Result, error)
	// Gone is the accounts of rec.Created that the host lacks, and unread the ones that its name service cannot answer for.
	Gone(ctx context.Context, rec accounts.Record) (gone, unread []string, err error)
}

var _ Accounts = accounts.Env{}

// The account step runs before the render that names its accounts, because a render reads the host's accounts and groups:
// an account in a group that reaches root gets no routine line. Accounts are never deleted, so a takeaway only drops a
// drop-in or a membership that tilism added.

// accountStep brings the host's accounts to w through the ledger. It forgets the accounts of Created that the host lacks
// before the steps and again after them, so a later account under the name is not taken for tilism's and a failed
// creation gets no routine lines. An account whose absence the name service cannot prove never fails the step, which
// would otherwise stop every revocation.
func (p *Pipeline) accountStep(ctx context.Context, w accounts.Want) error {
	l, err := p.cfg.Store.Ledger(ctx)
	if err != nil {
		return err
	}
	return p.stepWith(ctx, l, w, l.Before)
}

// stepWith is accountStep over a ledger that the caller opened, with before as the hook that Apply calls ahead of each
// step. It has no deadline of its own: each tool call ends at its own, so a hung tool costs the run this step and not the
// revocations behind it.
func (p *Pipeline) stepWith(ctx context.Context, l *state.Ledger, w accounts.Want, before func(accounts.Step) error) error {
	reported := map[string]bool{}
	if err := p.forgetGone(ctx, l, reported); err != nil {
		return err
	}
	res, err := p.cfg.Accounts.Apply(ctx, w, l.Record(), before)
	for _, r := range res.Refused {
		p.danger("an account of the document is refused: " + r.Error())
	}
	for _, name := range res.Lost {
		p.danger("the account " + name + " that Tilism Access added to groups is not on this host any more, so Tilism Access forgets the memberships that it took back")
	}
	err = errors.Join(err, l.Done(res.Ran))
	return errors.Join(err, p.forgetGone(ctx, l, reported))
}

// forgetGone forgets the accounts of the ledger's Created that the host lacks. Ledger.Done keeps a failed creation in
// Created, so stepWith runs it after Apply too, ahead of the render that gives routine lines to everything in Created.
func (p *Pipeline) forgetGone(ctx context.Context, l *state.Ledger, reported map[string]bool) error {
	gone, unread, err := p.cfg.Accounts.Gone(ctx, l.Record())
	if err != nil {
		return err
	}
	for _, name := range unread {
		if !reported[name] {
			reported[name] = true
			p.danger("the host's name service cannot say whether the account " + name + " that Tilism Access made is still there, so it stays Tilism Access's")
		}
	}
	return l.Forget(gone)
}

// documentAccounts is the account step for the document that publish is about to swap in. When gives is set (the
// document widens or is the first) its failure refuses the publish; for a narrowing it is a danger line, since no
// failure of the accounts may hold off a narrowing.
func (p *Pipeline) documentAccounts(ctx context.Context, g bundle.Grants, gives bool) error {
	w, err := accounts.NewWant(g, p.cfg.Family)
	if err == nil {
		err = p.accountStep(ctx, w)
	}
	switch {
	case err == nil:
		return nil
	case gives:
		return fmt.Errorf("apply: the accounts of the document cannot be made: %w", err)
	}
	p.danger("the accounts of the document are not made, and the narrowing lands all the same: " + err.Error())
	return nil
}

func (p *Pipeline) appliedWant(ctx context.Context) (accounts.Want, error) {
	var g bundle.Grants
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return accounts.Want{}, err
	}
	if ok {
		if g, err = grantsOf(doc); err != nil {
			return accounts.Want{}, err
		}
	}
	return accounts.NewWant(g, p.cfg.Family)
}

// retryRoles is the account step of the prologue, for the applied document. Damage of accounts.json or of the applied
// document fails the prologue, and any other failure is a danger line, since 1 failing useradd must not hold off the
// narrowings of the run. The unrendered marker is written ahead of the first step, so a crash between the step and the
// marker still has the next run render.
func (p *Pipeline) retryRoles(ctx context.Context) error {
	w, err := p.appliedWant(ctx)
	if err != nil {
		return err
	}
	l, err := p.cfg.Store.Ledger(ctx)
	if err != nil {
		return err
	}
	marked := false
	before := func(s accounts.Step) error {
		if !marked {
			if err := p.cfg.Store.MarkUnrendered(ctx); err != nil {
				return err
			}
			marked = true
		}
		return l.Before(s)
	}
	if err := p.stepWith(ctx, l, w, before); err != nil {
		p.danger("the accounts are not brought to the applied document, and the next run tries again: " + err.Error())
	}
	return nil
}

// takeBackAccess brings the accounts of a rolled-back host to a Want that lists nothing, so every drop-in of apply's own and every membership that
// tilism added goes, and a later way into these accounts cannot reach root. A failed takeaway is a danger line and never the error, and each later
// run tries it again.
func (p *Pipeline) takeBackAccess(ctx context.Context) (bool, error) {
	if taken, err := p.cfg.Store.RollBackAccessTaken(ctx); err != nil || taken {
		return taken, err
	}
	w, err := accounts.NewWant(bundle.Grants{}, p.cfg.Family)
	if err == nil {
		err = p.accountStep(ctx, w)
	}
	if err != nil {
		// accounts.Env reads the whole host even for an empty Want, so a failed read keeps every drop-in, the root
		// account's included, and lands here too.
		p.danger(fmt.Sprintf("this server is rolled back, but the sudoers drop-ins that Tilism Access wrote (%s), the root account's "+
			"passwordless one included, may still be there, since they could not be taken back: %v; each run tries again",
			accounts.DropIns(p.cfg.Platform.Profile().SudoersDir), err))
		return false, nil
	}
	return true, nil
}

// revertFacts runs the account step for the confirmed document g before the render of a revert, so that the scan of the accounts that reach root reads the groups
// that g gives back. A revert never refuses: a failure is a danger line and the render goes on with the host as it is.
func (p *Pipeline) revertFacts(ctx context.Context, g bundle.Grants) (render.Input, error) {
	w, err := accounts.NewWant(g, p.cfg.Family)
	if err == nil {
		err = p.accountStep(ctx, w)
	}
	if err != nil {
		p.danger("the accounts are not brought to the confirmed document before its render, and the next run tries again: " + err.Error())
	}
	return p.facts(ctx, g)
}

// afterFailedRevert puts the accounts back to the applied document when a revert failed before its swap, after
// revertFacts had brought them to the confirmed document.
func (p *Pipeline) afterFailedRevert(ctx context.Context) {
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		p.danger("the accounts stay where the failed revert left them, since the applied document cannot be read, and the next run's revert goes on")
		return
	}
	live, err := p.cfg.Generations.LiveDocument()
	switch {
	case err != nil:
		p.danger("the accounts stay where the failed revert left them, since the live generation cannot be read, and the next run's revert goes on: " + err.Error())
	case live == doc.Hash():
		p.converge(ctx)
	}
}

// converge is the account step for the applied document, after the accounts followed another one. A failure is a danger
// line, and the next prologue's retryRoles tries again.
func (p *Pipeline) converge(ctx context.Context) {
	if err := p.retryRoles(ctx); err != nil {
		p.danger("the accounts are not brought back to the applied document, and the next run tries again: " + err.Error())
	}
}
