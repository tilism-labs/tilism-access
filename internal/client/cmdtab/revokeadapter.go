package cmdtab

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func (c *Call) removal() removalEngine {
	return publishRemoval{publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}}
}

// publishRemoval is the production [removalEngine], an adapter over publish's removal. It maps the phases, the ends and the
// stops of publish to the form's, and decides nothing.
type publishRemoval struct{ p publish.Publisher }

// Begin takes the mode lock and the owner lock and reads the state ([keys.Admin.HoldState]), which the session holds until its
// Close.
func (e publishRemoval) Begin(context.Context) (removalSession, error) {
	held, err := e.p.Admin.HoldState()
	if err != nil {
		return nil, stopped(err)
	}
	return &publishSession{p: e.p, held: held}, nil
}

// publishSession is 1 run of the removal under the lock that held holds. m is the removal that Follow opened, which every
// step after Follow reads.
type publishSession struct {
	p    publish.Publisher
	held *keys.HeldState
	m    *publish.Removal
}

func (s *publishSession) Close() error { return s.held.Release() }

func (s *publishSession) Held() bool { return s.held.State.Removal != nil }

func (s *publishSession) Follow(ctx context.Context) error {
	m, err := s.p.OpenRemoval(ctx, s.held.Paths, s.held.State)
	s.m = m
	return stopped(err)
}

var phases = map[publish.RemovalPhase]removalPhase{
	publish.RemovalNone:   phaseNone,
	publish.RemovalChosen: phaseChosen,
	publish.RemovalLetGo:  phaseLetGo,
	publish.RemovalSigned: phaseSigned,
	publish.RemovalLanded: phaseLanded,
}

func (s *publishSession) Phase(ctx context.Context, run removalRun) (removalView, error) {
	v, err := s.m.Phase(ctx, run.Label)
	if err != nil {
		return removalView{}, stopped(err)
	}
	return removalView{Phase: phases[v.Phase], Choice: removalChoice{Label: v.Label, DropCarry: v.DropCarry}}, nil
}

func (s *publishSession) LetGo(ctx context.Context) error { return stopped(s.m.LetGo(ctx)) }

func (s *publishSession) Land(ctx context.Context) (removalDoc, error) { return s.docOf(s.m.Land(ctx)) }

func (s *publishSession) Resend(ctx context.Context) (removalDoc, error) {
	return s.docOf(s.m.Resend(ctx))
}

func (s *publishSession) Choose(ctx context.Context, run removalRun) (removalDoc, error) {
	return s.docOf(s.m.Choose(ctx, publish.RemovalRun{Label: run.Label, ConfirmDrops: run.ConfirmDrops, DropCarry: run.DropCarry}))
}

// docOf is the document of where a step ended, and its stop. `started` is read from the state after the step, which holds the
// record from the yes until the write that ends the removal.
func (s *publishSession) docOf(end publish.RemovalEnd, err error) (removalDoc, error) {
	doc := removalDoc{
		ChainReached: end.ChainReached, PostedTo: end.PostedTo, Refused: end.Refused, RevouchRefused: end.RevouchRefused,
		Restore: end.Restore, Threshold: end.Threshold, Started: s.Held(),
	}
	if end.Candidates != nil {
		doc.Candidates = end.Candidates
	}
	if end.Drops != nil {
		doc.Drops = end.Drops
	}
	if end.Waiting != "" {
		doc.WaitingFor = []string{end.Waiting}
	}
	return doc, stopped(err)
}

// stopped is err as the stop that it ends the run with, by publish's id ([publish.RemovalStopID]), and an end that prints no
// document ([endsWithoutDocument]) as it is.
func stopped(err error) error {
	if err == nil || endsWithoutDocument(err) {
		return err
	}
	return &removalStop{ID: publish.RemovalStopID(err), Err: err}
}
