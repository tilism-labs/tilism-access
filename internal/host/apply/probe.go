package apply

import (
	"context"
	"errors"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
)

// probeBound is how long after its swap a change armed with no window may wait for the login probe. revertDue then
// reverts it as refused, so that a reload that keeps failing holds no grants document off for longer.
const probeBound = 10 * time.Minute

// probe is the 1 way that the pipeline makes a login probe of the live generation. While the reload marker stands, or
// cannot be read, it makes none and judged is false, since sshd reads its configuration only at a reload and a probe would
// judge a state that sshd does not serve. verdict is the probe's answer when judged is true.
func (p *Pipeline) probe(ctx context.Context) (judged bool, verdict error) {
	if why := p.unread(); why != "" {
		p.danger("the login probe waits, since " + why)
		return false, nil
	}
	return true, p.cfg.Probe(ctx)
}

// waits is why no grants document may land now, naming the change that waits, and "" when one may. A document that landed
// over an armed change would be undone with it, which gives back what a narrowing took away.
func (p *Pipeline) waits(ctx context.Context) (string, error) {
	if why, err := p.stagedWaits(ctx); err != nil || why != "" {
		return why, err
	}
	rec, held, err := p.guard.Read(ctx)
	if err != nil || !held {
		return "", err
	}
	change := "the change to " + lastOf(rec)
	if why := p.unread(); why != "" {
		if rec.Window != 0 {
			return change + " with the owner's window waits for sshd's reload, since " + why, nil
		}
		return change + " waits for the login probe until " + bound(rec) + ", since " + why, nil
	}
	switch c, err := p.probes(ctx, rec); {
	case err != nil:
		return "", err
	case c == claimUnknown:
		return change + " waits until " + bound(rec) + ", since the manifest of the live generation cannot be read, so whether it is the login probe's cannot be told", nil
	case c == claimProbe:
		return change + " has not been confirmed or reverted after its login probe", nil
	}
	return "", nil
}

// stagedWaits is why a document that is staged waits, and "" when none is. A second document staged over it would lose the
// stage that settle decides by.
func (p *Pipeline) stagedWaits(ctx context.Context) (string, error) {
	a, staged, err := p.cfg.Store.Staged(ctx)
	if err != nil || !staged {
		return "", err
	}
	_, have, err := p.cfg.Store.Applied(ctx)
	switch {
	case err != nil:
		return "", err
	case !have:
		return "the first document " + a.Doc.Hash() + " is staged and has not been probed", nil
	}
	return "the document " + a.Doc.Hash() + " is staged, and the next run's settle records it or undoes it", nil
}

func (p *Pipeline) unread() string {
	switch pending, err := p.cfg.Generations.ReloadPending(); {
	case err != nil:
		return "whether sshd has read the live generation cannot be told: " + err.Error()
	case pending:
		return "sshd has not read the live generation, which the next reload that succeeds gives it"
	}
	return ""
}

type claim uint8

const (
	claimRevert claim = iota
	claimProbe
	// claimUnknown is a change armed with no window whose live generation's manifest cannot be read. revertDue leaves it
	// for Heal until probeBound has passed.
	claimUnknown
)

// probes is whose rec is to judge: the login probe's when rec is a change armed with no window whose applied document the
// live generation renders, matched by document and not by generation name. A record that the owner's revert marked is the
// revert's whatever else holds, so that a revert cut short never ends as a confirm.
func (p *Pipeline) probes(ctx context.Context, rec revert.Record) (claim, error) {
	if rec.Window != 0 || rec.Reverting {
		return claimRevert, nil
	}
	last := lastOf(rec)
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok || doc.Hash() != last {
		return claimRevert, err
	}
	switch live, err := p.cfg.Generations.LiveDocument(); {
	case errors.Is(err, generation.ErrBrokenLink):
		return claimRevert, nil
	case errors.Is(err, generation.ErrDamaged):
		return claimUnknown, nil
	case err != nil:
		return claimRevert, err
	case live == last:
		return claimProbe, nil
	}
	return claimRevert, nil
}

// overdue is whether probeBound has passed since rec's swap, or the clock was set back past the time rec was made, so
// that a clock set back never stretches the bound. A clock that jumps forward refuses the change early, which never
// widens access.
func (p *Pipeline) overdue(rec revert.Record) bool {
	now := p.cfg.Clock()
	return !now.Before(time.Unix(rec.Deadline, 0).Add(probeBound)) || rec.SetBack(now)
}

func bound(rec revert.Record) string {
	return time.Unix(rec.Deadline, 0).Add(probeBound).UTC().Format(time.RFC3339)
}

func lastOf(rec revert.Record) string { return rec.Unconfirmed[len(rec.Unconfirmed)-1] }
