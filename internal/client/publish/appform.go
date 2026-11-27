package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	WaitOtherChanges = "other-changes"
	WaitCoSigners    = "co-signers"
)

var ErrNotStaged = errors.New("no staged change has that ID, so nothing was signed")

// notStaged is [ErrNotStaged] for change, which is quoted and clipped because it is the caller's text and is never read for
// parts.
func notStaged(change string) error {
	return fmt.Errorf("%w: %s", ErrNotStaged, canon.Quote([]byte(change)))
}

var errOtherChanges = errors.New("publish: other changes are staged beside the named one")

var errMoveRun = errors.New("a staged move of this device's key is published by tilism key add --json's own run, which this build does not have yet (#1128), so nothing was signed")

// AppResult is what [Publisher.PublishApp] found, which `tilism publish --json` prints as its document. Policy is nil when the
// run published none, and PostedTo and Refused are in the policy's order, each server once, and never nil.
type AppResult struct {
	Changes  []keys.StagedChange
	Policy   *keys.Head
	PostedTo []string
	Refused  []string
	Waiting  string
}

// appReport collects the servers whose grants document a run's coordinator took or refused. A nil report collects nothing,
// so only [Publisher.PublishApp] pays for it.
type appReport struct{ posted, refused map[string]bool }

func newAppReport() *appReport {
	return &appReport{posted: map[string]bool{}, refused: map[string]bool{}}
}

func (r *appReport) post(server string) {
	if r != nil {
		r.posted[server] = true
	}
}

func (r *appReport) refuse(server string) {
	if r != nil {
		r.refused[server] = true
	}
}

func (r *appReport) lists(doc policydoc.Doc) (posted, refused []string) {
	order := func(set map[string]bool) []string {
		out := []string{}
		for _, server := range hostNames(doc) {
			if set[server] {
				out = append(out, server)
			}
		}
		for _, server := range slices.Sorted(maps.Keys(set)) {
			if !slices.Contains(out, server) {
				out = append(out, server)
			}
		}
		return out
	}
	return order(r.posted), order(r.refused)
}

// choose is the 1 owner of what a run publishes. With an ID it is [ErrNotStaged] unless a staged change has it and
// [errOtherChanges] unless that is the only one; without one it is nothing, else a `key-move` alone, else a `seal-key` alone, else
// everything. Both kinds publish alone because the signer allows no other edit beside them.
func choose(staged []keys.StagedChange, change string) ([]keys.StagedChange, error) {
	if change != "" {
		i := slices.IndexFunc(staged, func(c keys.StagedChange) bool { return c.ID == change })
		switch {
		case i < 0:
			return nil, notStaged(change)
		case len(staged) > 1:
			return nil, errOtherChanges
		}
		return staged[i : i+1], nil
	}
	for _, kind := range []string{keys.KindKeyMove, keys.KindSealKey} {
		if i := slices.IndexFunc(staged, func(c keys.StagedChange) bool { return c.Kind == kind }); i >= 0 {
			return staged[i : i+1], nil
		}
	}
	return staged, nil
}

func runnable(pick []keys.StagedChange) error {
	if slices.ContainsFunc(pick, func(c keys.StagedChange) bool { return c.Kind == keys.KindKeyMove }) {
		return errMoveRun
	}
	return nil
}

func isSealKey(pick []keys.StagedChange) bool {
	return len(pick) == 1 && pick[0].Kind == keys.KindSealKey
}

type classified struct {
	staged []keys.StagedChange
	over   overCompiled
	kept   *changes.Change
}

func (p Publisher) classify(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan) (classified, error) {
	head := pl.head.Doc()
	staged, err := s.StagedChanges(head)
	if err != nil {
		return classified{}, err
	}
	c := classified{}
	var edit, seal bool
	switch kept, err := changes.Read(ctx, filepath.Join(paths.Owner, localstate.PendingPublishFile)); {
	case err == nil:
		c.kept = &kept
		pair, err := kept.Doc()
		if err != nil {
			return classified{}, err
		}
		if edit, err = policy.EditsBeyondKeys(head, pair); err != nil {
			return classified{}, err
		}
		seal = s.SealKeyStaged(head)
	case !errors.Is(err, fs.ErrNotExist):
		return classified{}, err
	default:
		if c.over, err = p.overHead(ctx, paths, service, s, pl.read, pl.head, nil, false); err != nil {
			return classified{}, err
		}
		if edit, err = policy.EditsBeyondKeys(head, c.over.out.Doc); err != nil {
			return classified{}, err
		}
		seal = p.gainSealKey(ctx, paths, s, head)
	}
	if edit {
		staged = append(staged, keys.StagedChange{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit})
	}
	if seal {
		staged = append(staged, keys.StagedChange{ID: keys.SealKeyID, Kind: keys.KindSealKey})
	}
	c.staged = staged
	return c, nil
}

// PublishApp is `tilism publish --json [--change ID]`: it publishes exactly the staged changes that [choose] names, behind the
// helper's 1 approval, and never asks a question. Nothing is signed before [choose] has returned. A signing key that shows the
// owner nothing refuses at the gate ([Publisher.confirm]), so nothing is signed.
func (p Publisher) PublishApp(ctx context.Context, change string) (AppResult, error) {
	if err := checkLife(p.Life); err != nil {
		return AppResult{}, err
	}
	app := p
	app.Admin.Out, app.Admin.Terminal, app.Republish, app.report = io.Discard, false, false, newAppReport()
	var res AppResult
	err := app.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		res, err = app.publishApp(ctx, paths, s, change)
		return err
	})
	return res, err
}

// publishApp is [Publisher.PublishApp] under the owner lock.
func (p Publisher) publishApp(ctx context.Context, paths localstate.Paths, s *keys.State, change string) (AppResult, error) {
	service, err := s.Service()
	if err != nil {
		return AppResult{}, err
	}
	later, err := laterState(*s)
	if err != nil {
		return AppResult{}, err
	}
	if !later && change != "" {
		return AppResult{}, notStaged(change)
	}
	pl, adopted, err := p.readyPlan(ctx, paths, service, s, later)
	if err != nil {
		return AppResult{}, err
	}
	if adopted {
		return p.published(s, policydoc.Doc{}, nil, nil), nil
	}
	var cl classified
	var pick []keys.StagedChange
	if later {
		if cl, err = p.classify(ctx, paths, service, s, pl); err != nil {
			return AppResult{}, err
		}
		switch pick, err = choose(cl.staged, change); {
		case errors.Is(err, errOtherChanges):
			return p.report.result(AppResult{Changes: cl.staged, Waiting: WaitOtherChanges}, pl.head.Doc()), nil
		case err != nil:
			return AppResult{}, err
		case len(pick) == 0:
			return p.report.result(AppResult{}, pl.head.Doc()), nil
		}
		if err = runnable(pick); err != nil {
			return AppResult{}, err
		}
		if err = p.holdsKept(*s, pl, cl, pick); err != nil {
			return AppResult{}, err
		}
		if p.afterClassifyOverride != nil {
			p.afterClassifyOverride()
		}
		pl.compile = p.compilePick(ctx, paths, service, s, pl, cl, pick)
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, *s, pl)
	switch {
	case errors.Is(err, ErrChangeWaits):
		return p.report.result(AppResult{Changes: cl.staged, Waiting: WaitCoSigners}, pl.head.Doc()), nil
	case errors.Is(err, errNothing):
		return AppResult{}, errors.New("the staged changes compile to the head's own policy, so nothing was signed")
	case err != nil:
		return AppResult{}, err
	}
	doc, err := p.sendPolicy(ctx, service, paths, s, file, pub, pl)
	if err != nil {
		return AppResult{}, err
	}
	// The coordinator holds the policy, so a grants document that did not go is told on Err and is no failure of the
	// run: the next run of either form sends what this device holds.
	if _, err := p.sendGrants(ctx, service, paths, s, doc, pub, pl.call); err != nil {
		say(p.Admin.Err, "tilism: %v\n", err)
	}
	return p.published(s, doc, cl.staged, pick), nil
}

// holdsKept refuses a pick that is not the publish of the pair that an earlier run kept: a seal pair is sent for a `seal-key`
// and any other pair for everything else.
func (p Publisher) holdsKept(s keys.State, pl plan, cl classified, pick []keys.StagedChange) error {
	if cl.kept == nil {
		return nil
	}
	pair, err := cl.kept.Doc()
	if err != nil {
		return err
	}
	if sealOnly(s, pl.head.Doc(), pair) == isSealKey(pick) {
		return nil
	}
	return fmt.Errorf("the policy that you signed earlier is kept, and it is not the publish of the change that this run would make, so nothing was sent. Run tilism change cancel %s to drop it", cl.kept.ID())
}

// compilePick reuses the compile that classified the staged changes and does not compile policy.yaml again, because what is signed
// is what was classified.
func (p Publisher) compilePick(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, cl classified, pick []keys.StagedChange) func() (compiled, error) {
	noVet := func(compiled) error { return nil }
	return func() (compiled, error) {
		over := cl.over
		if isSealKey(pick) {
			var err error
			if over, err = p.sealOverHead(ctx, paths, service, s, pl.read, pl.head); err != nil {
				return compiled{}, err
			}
		}
		return p.compileOver(ctx, paths, service, s, pl.read, pl.head, pl.expired, over, noVet)
	}
}

func (p Publisher) published(s *keys.State, doc policydoc.Doc, staged, pick []keys.StagedChange) AppResult {
	res := AppResult{Changes: pick}
	if left := slices.DeleteFunc(slices.Clone(staged), func(c keys.StagedChange) bool {
		return slices.ContainsFunc(pick, func(d keys.StagedChange) bool { return d.ID == c.ID })
	}); len(left) > 0 {
		res.Changes, res.Waiting = left, WaitOtherChanges
	}
	if s.Head != nil {
		head := *s.Head
		res.Policy = &head
	}
	return p.report.result(res, doc)
}

func (r *appReport) result(res AppResult, doc policydoc.Doc) AppResult {
	res.PostedTo, res.Refused = r.lists(doc)
	return res
}
