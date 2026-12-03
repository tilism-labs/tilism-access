package apply

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
)

var (
	// ErrProbeOwns is a confirm of a change that waits for the login probe and not for the owner: one armed with no window,
	// which the probe confirms once sshd reads its generation, so that no confirm by hand skips the probe.
	ErrProbeOwns = errors.New("apply: the change waits for the login probe, which confirms it, and not for an owner's confirm")
	// ErrUnprobed is a confirm of an owner's window that the login probe has not passed. A confirm then would keep a lockout
	// with no revert armed behind it, and the window's deadline still reverts the change.
	ErrUnprobed = errors.New("apply: the change is not confirmed, since the login probe has not passed the live generation; " +
		"once sshd has reloaded, run tlmaccess-apply run and confirm again, or revert the change with tlmaccess-apply revert")
	// ErrConfirmLate is a confirm of a change that is due to be reverted: its deadline passed during the run, or the owner's
	// revert marked it. This run's epilogue or the next run reverts it.
	ErrConfirmLate = errors.New("apply: the change is due to be reverted, since its deadline passed or the owner asked to revert it, " +
		"so it is not confirmed, and this run or the next one reverts it")
)

// Confirmation is what Confirm accepted. Documents are the hashes of every document of the owner's window, oldest first,
// and Applied is the last of them, which the host runs; both are empty when no change waited.
type Confirmation struct {
	Documents []string
	Applied   string
}

// Confirm accepts the change that waits for the owner (`tlmaccess-apply confirm`). It belongs in Run's body after the
// prologue, so that a change whose deadline has passed is reverted first and never confirmed late. A window is confirmed
// only once the login probe passes the live generation, and any other answer is ErrUnprobed.
func (p *Pipeline) Confirm(ctx context.Context) (Confirmation, error) {
	if !p.running {
		return Confirmation{}, ErrNotLocked
	}
	rec, held, err := p.guard.Read(ctx)
	switch {
	case err != nil || !held:
		return Confirmation{}, err
	case rec.Window == 0:
		return Confirmation{}, ErrProbeOwns
	case rec.Expired(p.boot()):
		return Confirmation{}, ErrConfirmLate
	}
	switch judged, verdict := p.probe(ctx); {
	case !judged:
		return Confirmation{}, ErrUnprobed
	case verdict != nil:
		return Confirmation{}, fmt.Errorf("%w: %w", ErrUnprobed, verdict)
	case rec.Expired(p.boot()):
		return Confirmation{}, ErrConfirmLate
	}
	if err := p.confirm(ctx); err != nil {
		return Confirmation{}, err
	}
	doc, _, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return Confirmation{}, err
	}
	return Confirmation{Documents: slices.Clone(rec.Unconfirmed), Applied: doc.Hash()}, nil
}

// Revert reverts the change that waits, whatever its deadline (`tlmaccess-apply revert`), and returns the documents it
// undid, oldest first. Its first step marks the record as the owner's revert, so that a revert that fails or that a crash
// cuts is finished by the next run. A revert whose render waits for a full revoked set is an error that wraps
// [bundle.ErrRevokedFull].
func (p *Pipeline) Revert(ctx context.Context) ([]string, error) {
	if !p.running {
		return nil, ErrNotLocked
	}
	if err := p.guard.MarkReverting(ctx); err != nil {
		return nil, err
	}
	before := len(p.report.Refused)
	err := p.revertNow(ctx)
	if err == nil {
		err = p.revertWaits(ctx)
	}
	return slices.Clone(p.report.Refused[before:]), err
}

// revertWaits is the error of an owner's revert whose change is still held once revertNow returned no error, which only a
// render that waits for a full revoked set leaves, and nil otherwise.
func (p *Pipeline) revertWaits(ctx context.Context) error {
	switch _, held, err := p.guard.Read(ctx); {
	case err != nil:
		return err
	case !held || p.full.met == nil:
		return nil
	}
	return fmt.Errorf("apply: the revert waits, and the change stays applied and armed until a render fits: %w", p.full.met)
}

// refuse reverts the change that waits as one that the login probe refused. It is made due first, so that a revert that
// fails is retried by the next run and never waits for the owner's deadline.
func (p *Pipeline) refuse(ctx context.Context) error {
	if err := p.guard.Expire(ctx); err != nil {
		return err
	}
	return p.revertNow(ctx)
}

// revertNow reverts the change that waits whatever its deadline, counts what the revert undid as the run's refused, and
// drops the confirmed.json that it leaves.
func (p *Pipeline) revertNow(ctx context.Context) error {
	var version uint64
	if rec, held, err := p.guard.Read(ctx); err == nil && held {
		version = p.keepReverted(ctx, rec)
	}
	res, err := p.guard.Revert(ctx)
	return errors.Join(p.reverted(ctx, res, err, version), p.finishConfirm(ctx))
}

// keepReverted keeps the rejection that the revert of rec will report, before the revert starts, and returns the version of
// the newest document that rec undoes, 0 when it is not known. Keeping is advice for the reports and never holds off a
// revert.
func (p *Pipeline) keepReverted(ctx context.Context, rec revert.Record) uint64 {
	newest := rec.Unconfirmed[len(rec.Unconfirmed)-1]
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		p.keepFailed(newest, err)
	} else if ok && doc.Hash() == newest {
		if g, isGrants := doc.Grants(); isGrants {
			p.keep(ctx, newest, g.Version)
			return g.Version
		}
	}
	kept, version, held, err := p.cfg.Store.KeptRejected(ctx)
	switch {
	case err != nil:
		p.keepFailed(newest, err)
	case held && kept == newest:
		return version
	case held:
		p.keep(ctx, "", 0)
	}
	return 0
}

// keep stores the document hash at version as the host's newest rejection, and the empty hash at version 0 clears it. A
// failure is a danger line and never an error of the caller, since it must never hold off the revert or the withdraw that
// follows.
func (p *Pipeline) keep(ctx context.Context, hash string, version uint64) {
	if err := p.cfg.Store.KeepRejected(ctx, hash, version); err != nil {
		p.keepFailed(hash, err)
	}
}

func (p *Pipeline) keepFailed(hash string, err error) {
	if hash == "" {
		p.danger("the rejection kept for an earlier revert is not cleared, so a later report may name a document that this revert did not undo: " + err.Error())
		return
	}
	p.danger(fmt.Sprintf("the rejection of the document %s is not kept, so a later report may not name it: %v", hash, err))
}

// confirm accepts the change that waits in 3 steps that the prologue finishes after a crash at any of them: confirmed.json
// becomes the applied document, the record goes, and confirmed.json goes.
func (p *Pipeline) confirm(ctx context.Context) error {
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return err
	}
	if err := p.cfg.Store.KeepConfirmed(ctx, doc.Hash()); err != nil {
		return err
	}
	if err := p.at("confirm-copied"); err != nil {
		return err
	}
	if err := p.guard.Confirm(ctx); err != nil {
		return err
	}
	if err := p.at("record-dropped"); err != nil {
		return err
	}
	return p.cfg.Store.DropConfirmed(ctx)
}

// reverted counts what a revert undid as refused, and the newest of it as the run's Rejected. version is the newest
// document's, 0 for a document whose version is not known. It returns err, except for a revert whose render waits for a
// full revoked set, which is no error: its record stays and a later run reverts once the wait ends.
func (p *Pipeline) reverted(ctx context.Context, res revert.Result, err error, version uint64) error {
	if !res.Reverted {
		if err != nil {
			p.afterFailedRevert(ctx)
		}
		if p.waitsWhileFull(err) {
			return nil
		}
		return err
	}
	p.keptLive(ctx)
	p.report.Refused = append(p.report.Refused, res.Unconfirmed...)
	n, why := len(res.Unconfirmed), ErrReverted
	if n > 1 {
		why = fmt.Errorf("%w, as were the documents before it (%d): %s", ErrReverted, n-1, strings.Join(res.Unconfirmed[:n-1], " "))
	}
	p.report.Rejected = &report.Rejected{Hash: res.Unconfirmed[n-1], Version: version, Why: why}
	p.danger(res.Dangers...)
	return err
}

// whileRolledBack is the whole of a run on a host marked as rolled back, which keeps the revocation records that sync delivers and applies no grants document. While the rollback is
// pending, sshd may still serve tilism's lines, so the kept records are rendered into its KRL.
func (p *Pipeline) whileRolledBack(ctx context.Context, t Trigger) error {
	err := p.withdrawn(ctx, t)
	if merr := p.advanceMark(ctx); merr != nil {
		return errors.Join(err, p.markFailed(ctx, merr))
	}
	var ierr error
	if t.Inbox != nil {
		ierr = p.pull(ctx, *t.Inbox, stagingNothingSink{p.sink(*t.Inbox), ErrRolledBack})
	}
	ierr = errors.Join(ierr, p.readmitPending(ctx))
	if p.report.RollBackPending {
		l, rerr := p.revoke(ctx)
		p.recordsLive(l)
		landed, lerr := p.rollBackLanded(ctx)
		if landed {
			err = nil
		}
		err = errors.Join(err, rerr, lerr)
	}
	return errors.Join(err, ierr, p.enforce(ctx))
}

// withdrawn has sshd serve no drop-in of tilism's, and records in the mark whether it does. A file at the drop-in path that
// is not tilism's link is damage that keeps the rollback pending, since removing it could break the host's own
// configuration.
func (p *Pipeline) withdrawn(ctx context.Context, t Trigger) error {
	var danger string
	linked, err := p.cfg.Publisher.Linked()
	held, herr := p.cfg.Store.RollBackForeign(ctx)
	switch {
	case errors.Is(err, generation.ErrForeignDropIn):
		path := p.cfg.Publisher.DropIn()
		p.danger(fmt.Sprintf("this server's rollback is pending, since its drop-in path %q holds a file that Tilism Access did not write, "+
			"which sshd may serve and which Tilism Access leaves, as removing it could break sshd's own configuration; "+
			"once it is removed, run tlmaccess-apply rollback again, which has sshd reload", path))
		return errors.Join(err, p.markPending(ctx, path))
	case err != nil:
	case linked || t.RollBack || held != "":
		danger, err = p.cfg.Publisher.Withdraw(ctx)
	default:
		danger, err = p.cfg.Publisher.FinishReload(ctx)
	}
	p.danger(danger)
	return p.settleRollBack(ctx, errors.Join(err, herr))
}

// rollBackLanded settles a pending rollback again after Revoke, whose publish has sshd reload, and says whether the
// rollback is done now. A rollback that a foreign file holds is left to the next run, whose Withdraw reloads after the
// file's removal.
func (p *Pipeline) rollBackLanded(ctx context.Context) (bool, error) {
	held, err := p.cfg.Store.RollBackForeign(ctx)
	if err != nil || held != "" {
		return false, err
	}
	if linked, err := p.cfg.Publisher.Linked(); err == nil && !linked {
		err := p.settleRollBack(ctx, nil)
		return p.report.RolledBack, err
	}
	return false, nil
}

// settleRollBack records the rollback as done once no reload waits and err is nil, and as pending otherwise. Only a done
// rollback takes the accounts back, since until then the owner may reach root only as the root account, whose sudo the
// run that finishes the rollback needs.
func (p *Pipeline) settleRollBack(ctx context.Context, err error) error {
	pending, perr := p.cfg.Generations.ReloadPending()
	err = errors.Join(err, perr)
	if err == nil && !pending {
		p.report.Dangers = slices.DeleteFunc(p.report.Dangers, func(d string) bool {
			return d == rollBackPendingDanger || strings.HasPrefix(d, generation.DangerNotReloaded)
		})
		p.danger(hostanswer.RolledBackDanger)
		var taken bool
		taken, err = p.takeBackAccess(ctx)
		if err = errors.Join(err, p.cfg.Store.SetRollBackDone(ctx, taken)); err == nil {
			p.report.RolledBack, p.report.RollBackPending = true, false
		}
		return err
	}
	p.danger(rollBackPendingDanger)
	return errors.Join(err, p.markPending(ctx, ""))
}

const rollBackPendingDanger = "this server's rollback is pending: sshd may still serve Tilism Access's drop-in, since its reload has not landed, and each run tries it again"

func (p *Pipeline) markPending(ctx context.Context, path string) error {
	p.report.RollBackPending = true
	return p.cfg.Store.SetRollBackPending(ctx, path)
}
