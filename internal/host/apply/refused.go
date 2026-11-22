package apply

import (
	"context"
	"errors"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
)

// refusals are the errors that name a document refused before its swap: the lockout checks' 3 refusals and `sshd -t` exiting
// non-zero. A check that could not run and every I/O error are none of them, so the host retries those.
var refusals = []error{lockout.ErrRefused, lockout.ErrTrapped, lockout.ErrOverridden, generation.ErrSshdRefused}

func isRefusal(err error) bool {
	return slices.ContainsFunc(refusals, func(refusal error) bool { return errors.Is(err, refusal) })
}

// rolledBack is whether the host's next applied report says rolled_back, and the version of the applied document (0 for
// none). A last report that cannot be read is no answer, and the caller names nothing then, which is the retry.
func (p *Pipeline) rolledBack(ctx context.Context) (rolled bool, applied uint64, err error) {
	var hash string
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return false, 0, err
	}
	if ok {
		g, err := grantsOf(doc)
		if err != nil {
			return false, 0, err
		}
		hash, applied = doc.Hash(), g.Version
	}
	if p.last == nil {
		return false, applied, nil
	}
	last, had, err := p.last()
	if err != nil {
		return false, applied, err
	}
	return report.RolledBack(last, had, hash, applied), applied, nil
}

// remember keeps the rejection of a document that a rolled-back host refused before its swap, then lists it in replaced.json
// so that no resend applies it. Only such a document may write durable state, since replaced.json has a hard cap and no
// eviction. The order matters: a crash between the 2 leaves a kept rejection that listKept lists.
func (p *Pipeline) remember(ctx context.Context, hash string, version uint64) (named bool, err error) {
	rolledBack, applied, err := p.rolledBack(ctx)
	if err != nil || !rolledBack || version <= applied {
		return false, err
	}
	p.keep(ctx, hash, version)
	if err := p.at("rejection-kept"); err != nil {
		return true, err
	}
	return true, p.cfg.Store.ListReplaced(ctx, hash)
}

// rejectBeforeSwap rejects the staged document a only when err is one of refusals and the host is rolled back. Any other
// host retries the document, since a rejection in every run would make a report due each minute.
func (p *Pipeline) rejectBeforeSwap(ctx context.Context, a verify.Applying, err error) error {
	if !isRefusal(err) {
		return nil
	}
	hash := a.Doc.Hash()
	g, _ := a.Doc.Grants() // a staged document is always a grants document
	named, rerr := p.remember(ctx, hash, g.Version)
	if named {
		p.report.Rejected = &report.Rejected{Hash: hash, Version: g.Version, Why: err}
	}
	return rerr
}

// listKept lists the kept rejection in replaced.json while the host is rolled back, which finishes what a crash between
// remember's keep and its listing left. No prologue revert can overwrite the kept document first, since a document that
// waits defers every other grants document.
func (p *Pipeline) listKept(ctx context.Context) error {
	rolledBack, _, err := p.rolledBack(ctx)
	if err != nil || !rolledBack {
		return err
	}
	hash, _, ok, err := p.cfg.Store.KeptRejected(ctx)
	if err != nil || !ok {
		return err
	}
	return p.cfg.Store.ListReplaced(ctx, hash)
}
