package apply

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// prologue finishes or undoes what an earlier run left, in order: Recover, FinishReload, the first read of the record (believeRecord), settle, a confirm that a crash cut short, the
// probe of an armed change, the due revert, RetryRoles and Heal. The probes follow FinishReload, since a probe before sshd's reload judges what sshd does not serve, and precede the
// revert, which must not undo a document that no probe refused. The first step after FinishReload that fails ends the prologue.
func (p *Pipeline) prologue(ctx context.Context, t Trigger) error {
	// A broken live link is damage that Heal mends below.
	if _, err := p.cfg.Generations.Recover(); err != nil && !errors.Is(err, generation.ErrBrokenLink) {
		return err
	}
	danger, err := p.cfg.Publisher.FinishReload(ctx)
	p.danger(danger)
	if err != nil {
		p.danger(generation.DangerNotReloaded + ", and the reload waits for the next run: " + err.Error())
	}
	steps := []func(context.Context) error{p.believeRecord, p.settle, p.finishConfirm}
	if t.Revert {
		steps = append(steps, p.guard.MarkReverting)
	}
	for _, step := range append(steps, p.probeArmed) {
		if err := step(ctx); err != nil {
			return err
		}
	}
	if err := p.revertDue(ctx, t); err != nil {
		return err
	}
	if err := p.retryRoles(ctx); err != nil {
		return err
	}
	var renders bool
	damage, err := p.cfg.Publisher.Heal(ctx, "heal-"+rand.Text(), p.appliedInput(ctx, &renders))
	p.danger(damage)
	if renders && (err == nil || errors.Is(err, generation.ErrPublished)) {
		p.keptLive(ctx)
	}
	if err != nil && errors.Is(err, generation.ErrPublished) {
		p.danger(err.Error())
		return nil
	}
	return err
}

// epilogue probes a change armed with no window that this run could not confirm, then checks the deadline and the confirm
// again. A probe step that fails ends the epilogue, since the deadline check would revert a change that the probe may have
// passed. The delegate keys are pruned last, against the documents that stay, and a prune that fails is danger and never
// the run's error.
func (p *Pipeline) epilogue(ctx context.Context) error {
	if err := p.probeArmed(ctx); err != nil {
		return err
	}
	if err := p.revertDue(ctx, Trigger{}); err != nil {
		return err
	}
	if err := p.finishConfirm(ctx); err != nil {
		return err
	}
	p.pruneDelegateKeys(ctx)
	p.dropRetired(ctx)
	return nil
}

// dropRetired drops the bytes of every retired target once no armed change can revert the generation under which its
// retire acts. A drop that fails is danger and never the run's error, since the target only counts a while longer.
func (p *Pipeline) dropRetired(ctx context.Context) {
	g, ok, err := p.droppable(ctx)
	if err == nil && ok {
		var ids []string
		if ids, err = verify.RetiredTargets(ctx, p.cfg.Store, g, p.mark); err == nil {
			err = p.cfg.Store.DropRecords(ctx, ids)
		}
	}
	if err != nil {
		p.danger("the retired records are not dropped, so they count in their rooms and the host total until a later run drops them: " + err.Error())
	}
}

func (p *Pipeline) droppable(ctx context.Context) (bundle.Grants, bool, error) {
	if _, armed, err := p.guard.Read(ctx); err != nil || armed {
		return bundle.Grants{}, false, err
	}
	if unrendered, err := p.cfg.Store.Unrendered(ctx); err != nil || unrendered {
		return bundle.Grants{}, false, err
	}
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return bundle.Grants{}, false, err
	}
	g, err := grantsOf(doc)
	return g, err == nil, err
}

// pruneDelegateKeys destroys the delegate keys that no document names and that do not wait, and says which by fingerprint,
// never by key, so that a key that went wrongly is traced from the status.
func (p *Pipeline) pruneDelegateKeys(ctx context.Context) {
	gone, err := p.cfg.Store.PruneDelegateKeys(ctx)
	switch {
	case err != nil && len(gone) > 0:
		p.danger(fmt.Sprintf("the prune of %d delegate keys that no document names failed while it wrote the keys that remain, so these may be destroyed already, by fingerprint: %s: %v",
			len(gone), strings.Join(gone, ", "), err))
	case err != nil:
		p.danger("the delegate keys that no document names are not pruned, so every key stays until a run can read the state: " + err.Error())
	case len(gone) > 0:
		p.danger(fmt.Sprintf("the run destroyed %d delegate keys that no document names, by fingerprint: %s", len(gone), strings.Join(gone, ", ")))
	}
}

// believeRecord is the first read of the record in a run, before every step that reads it. A record that cannot be
// believed is set aside with its confirmed.json, because a cap or refusal never blocks a revocation or a removal, and a
// failed move leaves it absent for this run.
func (p *Pipeline) believeRecord(ctx context.Context) error {
	const what = "the record of the change that waits cannot be believed, so "
	const after = ", the change that it named stays applied with no window, and a narrowing published now applies as usual: "
	aside, err := p.guard.Believe(ctx, p.runningHash, state.ConfirmedName)
	switch {
	case aside.Why == nil:
		return err
	case err != nil:
		p.unmoved = true
		moved := ""
		if len(aside.To) > 0 {
			moved = " after it set aside " + strings.Join(aside.To, " and ")
		}
		p.danger(what + "this run takes it as absent and the next run sets it aside again, since setting its files aside failed" + moved + after + aside.Why.Error() + ": " + err.Error())
	default:
		p.danger(what + "its files are set aside as " + strings.Join(aside.To, " and ") + after + aside.Why.Error())
	}
	return nil
}

// runningHash is the hash of the staged document when it went live, else of the applied one, and "" when neither names one.
// Believe judges the record by it, since a run that stopped between a staged swap and its record leaves applied.json naming
// the document before it.
func (p *Pipeline) runningHash(ctx context.Context) (string, error) {
	switch a, _, live, err := p.liveStage(ctx); {
	case err != nil:
		return "", err
	case live:
		return a.Doc.Hash(), nil
	}
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return "", err
	}
	return doc.Hash(), nil
}

// settle resolves the document that applying.json stages: one that went live is recorded, or probed when it is a first
// document that replaced.json does not list, and one that never went live has its Arm taken back. An unrecorded newer
// live generation would let the next render or revert drop what it holds.
func (p *Pipeline) settle(ctx context.Context) error {
	a, staged, live, err := p.liveStage(ctx)
	if err != nil || !staged {
		return err
	}
	if !live {
		return p.undo(ctx, a)
	}
	_, have, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return err
	}
	if have {
		return p.record(ctx, a)
	}
	replaced, err := p.cfg.Store.Replaced(ctx)
	if err != nil {
		return err
	}
	if slices.Contains(replaced, a.Doc.Hash()) {
		return p.withdraw(ctx, a)
	}
	_, err = p.first(ctx, a)
	return err
}

// undo takes back the stage of a document that never went live: its Arm, then the confirmed.json that the Arm needed once
// no record is left, then the stage. A crash at any step has the next run's settle undo it again.
func (p *Pipeline) undo(ctx context.Context, a verify.Applying) error {
	if _, err := p.guard.Disarm(ctx, a.Doc.Hash()); err != nil {
		return err
	}
	if err := p.finishConfirm(ctx); err != nil {
		return err
	}
	return p.cfg.Store.Unstage(ctx)
}

// probeArmed judges by the login probe a change that waits with no window and whose document the live generation renders,
// so that no such change is reverted unprobed. A change that the owner's revert marked is never probed, and revertDue
// finishes its revert.
func (p *Pipeline) probeArmed(ctx context.Context) error {
	rec, held, err := p.guard.Read(ctx)
	if err != nil || !held {
		return err
	}
	if c, err := p.probes(ctx, rec); err != nil || c != claimProbe {
		return err
	}
	return p.judge(ctx, true, rec, &Outcome{})
}

// revertDue reverts the change that waits when it is expired, or whatever the deadline when the run is its watchdog or a
// revert of it stopped after its swap. It waits while a document is staged, and leaves a change that is the probe's or
// whose claim is unknown. Either wait ends at probeBound after the swap on the boot clock (overdue), when the change is
// reverted as refused.
func (p *Pipeline) revertDue(ctx context.Context, t Trigger) error {
	rec, held, err := p.guard.Read(ctx)
	if err != nil || !held {
		return err
	}
	if _, staged, err := p.cfg.Store.Staged(ctx); err != nil || staged {
		return err
	}
	// now is read once, so that a deadline that passes between the decision to keep and RevertIfExpired's own check cannot
	// revert a document that was never kept.
	now := p.boot()
	c, err := p.probes(ctx, rec)
	switch {
	case err != nil:
		return err
	case c != claimRevert && overdue(rec, now):
		p.danger("the change to " + lastOf(rec) + " is reverted as refused, since the login probe had not judged it " + probeBound.String() + " after its swap")
		return p.refuse(ctx)
	case c == claimUnknown:
		p.danger("the change to " + lastOf(rec) + " is left for Heal for " + bound + ", since the manifest of the live generation cannot be read")
		return nil
	case c == claimProbe:
		return nil
	}
	cut, err := p.revertCut(rec)
	if err != nil {
		return err
	}
	forced := cut || (t.RevertID != "" && rec.ID == t.RevertID)
	var version uint64
	if forced || rec.Expired(now) {
		version = p.keepReverted(ctx, rec)
	}
	var res revert.Result
	if forced {
		res, err = p.guard.Revert(ctx)
	} else {
		res, err = p.guard.RevertIfExpired(ctx, now)
	}
	// The revert leaves confirmed.json, which names the document that is applied again. A document that lands later would
	// make it name one that is not applied, which finishConfirm takes for damage, so it goes now.
	return errors.Join(p.reverted(ctx, res, err, version), p.finishConfirm(ctx))
}

// revertCut is whether rec's revert swapped and stopped before its record went: the live generation renders rec's confirmed
// document while rec still waits. Such a revert is finished whatever the deadline, since an owner's `revert` that a crash
// cut short would otherwise hold Revoke off.
func (p *Pipeline) revertCut(rec revert.Record) (bool, error) {
	switch live, err := p.cfg.Generations.LiveDocument(); {
	case errors.Is(err, generation.ErrBrokenLink), errors.Is(err, generation.ErrDamaged):
		return false, nil
	case err != nil:
		return false, err
	default:
		return live == rec.Confirmed, nil
	}
}

// finishConfirm leaves confirmed.json only where a change waits for it. With a record, a confirmed.json of the applied
// document that is not the record's own is a confirm that a crash cut after its first step, which it finishes; any other
// confirmed.json is damage. The 1 exception is a run that could not set aside a record that it could not believe
// (unmoved), whose confirmed.json stays for the next run to move.
func (p *Pipeline) finishConfirm(ctx context.Context) error {
	kept, there, err := p.cfg.Store.ConfirmedHash(ctx)
	if err != nil || !there {
		return err
	}
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return err
	}
	rec, held, err := p.guard.Read(ctx)
	if err != nil {
		return err
	}
	applied := ok && kept == doc.Hash()
	switch {
	case held && kept == rec.Confirmed:
		return nil
	case held && applied:
		if err := p.guard.Confirm(ctx); err != nil {
			return err
		}
		return p.cfg.Store.DropConfirmed(ctx)
	case !held && applied:
		return p.cfg.Store.DropConfirmed(ctx)
	case !held && p.unmoved:
		return nil
	}
	return fmt.Errorf("%w: confirmed.json holds the document %s, which no change that waits names and which is not the applied one", state.ErrDamaged, kept)
}

// appliedInput sets renders when it gives Heal an input, which Heal then publishes.
func (p *Pipeline) appliedInput(ctx context.Context, renders *bool) func() (string, render.Input, bool, error) {
	return func() (string, render.Input, bool, error) {
		doc, ok, err := p.cfg.Store.Applied(ctx)
		if err != nil || !ok {
			return "", render.Input{}, false, err
		}
		in, err := p.inputOf(ctx, doc)
		*renders = err == nil
		return doc.Hash(), in, true, err
	}
}
