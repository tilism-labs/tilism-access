package apply

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
)

// ErrFirstRefused is why a first document that withdraw took back counts as refused: the login probe refused it, and no
// revert could undo it.
var ErrFirstRefused = errors.New("apply: the login probe refused the first document, which is withdrawn")

// first is the login probe's verdict on a first document whose generation is live, before the document is recorded, since
// a first document has no revert to undo it. A pass, or a probe that could not tell, records it, and a refusal withdraws
// it. A link that fails or a probe that waits for sshd's reload keeps the stage for the next run's settle.
func (p *Pipeline) first(ctx context.Context, a verify.Applying) (applied bool, err error) {
	if !p.link(ctx) {
		return false, nil
	}
	judged, err := p.probe(ctx)
	switch {
	case !judged:
		return false, nil
	case errors.Is(err, loginprobe.ErrRefused):
		p.danger("the login probe refused the first document, so its drop-in is withdrawn: " + err.Error())
		return false, p.withdraw(ctx, a)
	case err != nil:
		p.danger("the login probe could not judge the live generation: " + err.Error())
	}
	return true, p.record(ctx, a)
}

// link is Publisher.Link, and whether the drop-in is linked and sshd was told. A failure, a failed reload included, is
// danger, since first keeps the stage for the next run's settle.
func (p *Pipeline) link(ctx context.Context) bool {
	danger, err := p.cfg.Publisher.Link(ctx)
	p.danger(danger)
	if err != nil {
		p.danger("the first document stays staged and unjudged, since its drop-in was not linked and read by sshd: " + err.Error())
	}
	return err == nil
}

// withdraw returns the host to enrolled with nothing applied, from a first document that the probe refused. The document is
// listed in replaced.json first, so that after a crash the next run's settle finishes the withdraw and never records it
// again; the drop-in link goes next, and the stage last. No step writes applied.json, so the host reads as nothing applied
// at every point.
func (p *Pipeline) withdraw(ctx context.Context, a verify.Applying) error {
	hash := a.Doc.Hash()
	g, _ := a.Doc.Grants()
	p.keep(ctx, hash, g.Version)
	p.report.Rejected = &report.Rejected{Hash: hash, Version: g.Version, Why: ErrFirstRefused}
	if err := p.cfg.Store.Withdraw(ctx, hash); err != nil {
		return err
	}
	if err := p.at("listed"); err != nil {
		return err
	}
	danger, err := p.cfg.Publisher.Withdraw(ctx)
	p.danger(danger)
	if err != nil {
		return err
	}
	if err := p.at("unlinked"); err != nil {
		return err
	}
	if err := p.cfg.Store.Unstage(ctx); err != nil {
		return err
	}
	p.converge(ctx)
	return nil
}
