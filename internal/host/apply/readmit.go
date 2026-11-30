package apply

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// record makes the staged document the applied one, marks the readmission of the records refused with Scope or Quorum, and
// removes the stage. It walks nothing, so no readmission sits between a document's swap and the revert that may be due for
// it. A document that sets routine_sync_hours starts the first sync window before it is recorded, so the window starts no
// later than the record.
func (p *Pipeline) record(ctx context.Context, a verify.Applying) error {
	next := a.Doc.Hash()
	if err := p.supersedeReadmission(ctx, next); err != nil {
		return err
	}
	if err := p.startSyncWindow(ctx, a.Doc); err != nil {
		return err
	}
	if err := p.cfg.Store.RecordApplied(ctx, a.Signed, a.Doc, a.Step); err != nil {
		return err
	}
	if err := p.at("recorded"); err != nil {
		return err
	}
	if err := p.cfg.Store.SetReadmitting(ctx, state.Readmission{Doc: next, Since: uint64(max(p.cfg.Clock().Unix(), 0))}); err != nil {
		return err
	}
	return p.cfg.Store.Unstage(ctx)
}

// startSyncWindow stores the run's clock as the host's first_sync_apply when doc sets routine_sync_hours, which the state
// keeps only while it holds none. It reads mark.json only for such a document.
func (p *Pipeline) startSyncWindow(ctx context.Context, doc bundle.Parsed) error {
	g, err := grantsOf(doc)
	if err != nil || g.RoutineSyncHours == 0 {
		return err
	}
	return p.cfg.Store.SetFirstSyncApply(ctx, p.cfg.Clock())
}

// finishReadmission ends the readmission that the marker names before publish stages next, since once next is recorded a
// record that only the earlier document admits would never be judged under it. A readmission that the budget cuts
// (ErrRunBudget) or that waits for a quarantine (errReadmitWaits) keeps its marker and leaves next unstaged, unless it has
// been unfinished for more than readmitDeferBound. That one, and one that fails otherwise, are danger, and next supersedes
// them.
func (p *Pipeline) finishReadmission(ctx context.Context, next string) error {
	m, ok, doc, have, err := p.marked(ctx)
	if err != nil || !ok || !have || doc.Hash() != m.Doc {
		return err
	}
	if p.unfinishedTooLong(m) {
		p.supersede(next, m, fmt.Sprintf("it was unfinished for more than %s", readmitDeferBound))
		return nil
	}
	if err := p.Revoke(ctx); err != nil {
		p.danger(fmt.Sprintf("the records ahead are not rendered before the readmission under document %s: %v", m.Doc, err))
	}
	switch err := p.readmitAll(ctx, doc, m); {
	case errors.Is(err, ErrRunBudget):
		return err
	case err != nil:
		p.supersede(next, m, "it failed before the document was staged: "+err.Error())
	}
	return nil
}

// unfinishedTooLong reads the wall clock against the time that the marker kept when its document was recorded, which a
// restart keeps. A marker that holds no time counts as unfinished too long, and a clock that went back counts as not.
func (p *Pipeline) unfinishedTooLong(m state.Readmission) bool {
	return p.cfg.Clock().Unix()-int64(m.Since) > int64(readmitDeferBound/time.Second) //nolint:gosec // G115: the decoder holds a number to 2^53-1
}

// supersedeReadmission says the 1 danger line of a readmission that the marker still names when next is recorded, once per
// run, so that one finishReadmission already gave up on has no second line. A marker of a document that a revert undid
// goes without a line.
func (p *Pipeline) supersedeReadmission(ctx context.Context, next string) error {
	m, ok, doc, have, err := p.marked(ctx)
	if err != nil || !ok || !have || m.Doc == next || p.superseded == m.Doc {
		return err
	}
	switch doc.Hash() {
	case m.Doc:
		p.supersede(next, m, "it was not finished before the document was staged")
	case next:
		p.supersede(next, m, "a crash cut it short after the next document was recorded")
	}
	return nil
}

func (p *Pipeline) supersede(next string, m state.Readmission, why string) {
	p.superseded = m.Doc
	p.danger(fmt.Sprintf("document %s supersedes the readmission under document %s, whose refused revocation records after %q wait for a document that could change their refusal: %s",
		next, m.Doc, m.After, why))
}

// recordsAhead runs the inbox's records stage now, under the applied document, when the marker names its unfinished readmission, so
// the round's records are kept before the next document is rendered. It does nothing outside the inbox step, and the stage runs at
// most once.
func (p *Pipeline) recordsAhead(ctx context.Context) error {
	if p.ahead == nil {
		return nil
	}
	m, ok, doc, have, err := p.marked(ctx)
	if err == nil && ok && have && doc.Hash() == m.Doc {
		p.ahead(ctx)
	}
	return err
}

func (p *Pipeline) marked(ctx context.Context) (m state.Readmission, ok bool, doc bundle.Parsed, have bool, err error) {
	if m, ok, err = p.cfg.Store.Readmitting(ctx); err != nil || !ok {
		return m, ok, doc, false, err
	}
	doc, have, err = p.cfg.Store.Applied(ctx)
	return m, ok, doc, have, err
}

// readmitPending comes after the inbox's records are kept and rendered, so that a flood of candidates never holds a new
// record off. A failure or a stop of the run's budget is danger and never stops the run, since the marker stays for the
// next run. A walk whose Cap verdicts waited (errReadmitWaits) is no danger.
func (p *Pipeline) readmitPending(ctx context.Context) error {
	m, ok, doc, have, err := p.marked(ctx)
	switch {
	case err != nil || !ok:
		return err
	case !have || doc.Hash() != m.Doc:
		return p.cfg.Store.Readmitted(ctx)
	}
	if err := p.readmitAll(ctx, doc, m); err != nil && !errors.Is(err, errReadmitWaits) {
		p.danger("the refused revocation records wait for the next run to judge them again under the applied document: " + err.Error())
	}
	return nil
}

// readmitAll judges again under doc every candidate after m.After, holding 1 batch at a time, so a full store costs no more
// memory than an empty one. The marker moves past each batch once its verdicts are written, so after a crash, a failure or a
// stop the next run goes on after the last batch judged. A verdict that waits for a quarantine (verify.ErrCapWaits) keeps
// the marker in Waits, and the walk ends with errReadmitWaits.
func (p *Pipeline) readmitAll(ctx context.Context, doc bundle.Parsed, m state.Readmission) error {
	g, err := grantsOf(doc)
	if err != nil {
		return err
	}
	batch := make([]verify.Candidate, 0, verify.ReadmitBatch)
	judge := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := p.stopReadmitting(ctx); err != nil {
			return err
		}
		p.budget.batches++
		waits, err := p.readmitBatch(ctx, batch)
		if err != nil {
			return err
		}
		m.Waits = m.Waits || waits
		m.After, batch = batch[len(batch)-1].ID, batch[:0]
		return p.cfg.Store.SetReadmitting(ctx, m)
	}
	for c, err := range verify.Candidates(g, p.cfg.Store.Readmissible(ctx, m.After)) {
		if err != nil {
			return err
		}
		if batch = append(batch, c); len(batch) == verify.ReadmitBatch {
			if err := judge(); err != nil {
				return err
			}
		}
	}
	if err := judge(); err != nil {
		return err
	}
	if m.Waits {
		m.After, m.Waits = "", false
		if err := p.cfg.Store.SetReadmitting(ctx, m); err != nil {
			return err
		}
		return errReadmitWaits
	}
	return p.cfg.Store.Readmitted(ctx)
}

// errReadmitWaits ends a walk whose verdict waits for a quarantine, with its marker kept. It is an ErrRunBudget, so
// publish holds the next document off as behind a budget cut, which readmitDeferBound bounds, and supersedeReadmission
// never drops the records that wait.
var errReadmitWaits error = waitsError{}

type waitsError struct{}

func (waitsError) Error() string {
	return "a record that its role's cap refuses waits while a held record is quarantined"
}

func (waitsError) Is(target error) bool { return target == ErrRunBudget }

// stopReadmitting returns ErrRunBudget when the run is RunBudget old or the change that waits is due for its revert
// (revert.Record.Expired), and nil when the run may start another batch. A run's first batch always goes ahead, so that
// every run moves the marker.
func (p *Pipeline) stopReadmitting(ctx context.Context) error {
	if p.budget.batches == 0 {
		return nil
	}
	if p.budgetSpent() {
		return ErrRunBudget
	}
	rec, held, err := p.guard.Read(ctx)
	if err != nil || !held || !rec.Expired(p.boot()) {
		return err
	}
	return fmt.Errorf("%w: the change to %s is due for its revert", ErrRunBudget, lastOf(rec))
}

// readmitBatch judges batch and writes each verdict. A record that does not load is the digest's to quarantine, so it
// keeps its file and its refusal, and so does a record that the cap refuses while a held record is quarantined, for which
// waits is set.
func (p *Pipeline) readmitBatch(ctx context.Context, batch []verify.Candidate) (waits bool, _ error) {
	sts := make([]verify.Held, len(batch))
	for i, c := range batch {
		var err error
		if sts[i], err = p.cfg.Store.Record(ctx, c.ID); err != nil {
			return false, err
		}
	}
	verdicts, err := p.check.Readmit(ctx, p.mark, sts)
	if err != nil {
		return false, err
	}
	for i, v := range verdicts {
		c := batch[i]
		switch {
		case v == nil:
			err = p.cfg.Store.Admit(ctx, c.ID)
		case errors.Is(v, verify.ErrCapWaits):
			// A refusal for the cap while a held record is quarantined is deferred, so the record keeps its refusal and
			// basis for a later judgment under the same document and is never refused for good.
			waits = true
			continue
		case errors.Is(v, bundle.ErrUnloadable):
			continue
		case verify.Readmissible(v):
			// A refusal with Quorum keeps its basis as one with Scope does, since the basis digests the role's key set, so a
			// later document that gives the role the key that signed it, such as a key that moves into the delegation that
			// the record names, judges it again.
			err = p.cfg.Store.Refuse(ctx, c.ID, c.Basis)
		default:
			err = p.cfg.Store.Refuse(ctx, c.ID, "") // a refusal with Cap is final
		}
		if err != nil {
			return false, err
		}
	}
	return waits, nil
}
