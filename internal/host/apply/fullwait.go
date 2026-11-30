package apply

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// fullWait is what a run leaves to wait while a render would pass the bound on the revoked set ([bundle.MaxRevoked]). The
// host keeps the live generation and its KRL meanwhile, so waiting never widens access.
type fullWait struct {
	documents int
	met       error
	rendered  bool
}

func (w *fullWait) ended() { w.rendered = w.met != nil }

func (p *Pipeline) waitsWhileFull(err error) bool {
	if !errors.Is(err, bundle.ErrRevokedFull) {
		return false
	}
	if p.full.met == nil {
		p.full.met = err
	}
	p.full.rendered = false
	return true
}

// deferWhileFull is the outcome of a grants document whose render, or the applied document's render it is weighed against,
// failed with err: Deferred with nothing staged when err is a full set, and false for any other err.
func (p *Pipeline) deferWhileFull(err error) (Outcome, bool) {
	if !p.waitsWhileFull(err) {
		return Outcome{}, false
	}
	p.full.documents++
	return Outcome{Verdict: verify.Verdict{Outcome: verify.Deferred, Reason: err}}, true
}

// fullLine is the danger line of a render whose set would pass the bound (full, which wraps [bundle.ErrRevokedFull]). It counts
// the records that wait for a render and the grants documents that this run deferred, and gives the ways that the wait ends.
func (p *Pipeline) fullLine(ctx context.Context, full error) string {
	waiting := "the records"
	if n, err := p.cfg.Store.KeptUnrendered(ctx); err == nil {
		waiting = fmt.Sprintf("%d records", n)
	}
	held := "the host keeps the live generation and its KRL and renders nothing new, a revert included"
	if p.full.rendered {
		held = "what that render was for waits, a revert or a grants document, though a later render of the run went live"
	}
	ends := "a copy of the quarantined record that parses replaces the stored one, root removes the stored copy, or enough carried " +
		"things that have a not_after pass it"
	if over := (*bundle.RevokedFullError)(nil); errors.As(full, &over) && !over.Quarantined {
		ends = "an owner retires some of the records of delegations that the grants document dropped, or they are spent, or the " +
			"entries of a copy that replaced a quarantined record past its room expire, or an owner retires that record"
	}
	return fmt.Sprintf("a render would pass the %d things that the revoked set may hold, so %s: %s that the host kept since the live "+
		"generation went live wait to take effect, and so do the grants documents that it defers (%d in this run), until %s: %v",
		bundle.MaxRevoked, held, waiting, p.full.documents, ends, full)
}

// keptLive restarts the count of the records that wait once a generation that read every kept record is live. A restart
// that fails leaves the count high, which overstates a wait and never hides one, so it fails no step that went live.
func (p *Pipeline) keptLive(ctx context.Context) {
	p.full.ended()
	_ = p.cfg.Store.KeptLive(ctx)
}
