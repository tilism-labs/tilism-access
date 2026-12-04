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
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	WaitOtherChanges = "other-changes"
	WaitCoSigners    = "co-signers"
	WaitHeadMoved    = "head-moved"
)

var ErrNotStaged = errors.New("no staged change has that ID, so nothing was signed")

// notStaged is [ErrNotStaged] for change, which is quoted and clipped because it is the caller's text and is never read for
// parts.
func notStaged(change string) error {
	return fmt.Errorf("%w: %s", ErrNotStaged, canon.Quote([]byte(change)))
}

// ErrNoHeadToRenew is a renewal in the app form before the account's first publish, when there is no head to sign again. The
// terminal's `tilism publish --republish` makes the first policy there.
var ErrNoHeadToRenew = errors.New("no policy is published yet, so there is no head to renew and nothing was signed")

var errOtherChanges = errors.New("publish: other changes are staged beside the named one")

var errMoveRun = errors.New("a staged move of this device's key is published by publish --json's own move run, which this build does not have yet, so nothing was signed")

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

// pickFor returns what the run publishes and whether the run ends there with the head as it is. A renewal is [errOtherChanges]
// while anything is staged, so nothing is signed beside an undecided change; otherwise its empty pick goes on, because it signs
// the head's own policy again.
func (p Publisher) pickFor(staged []keys.StagedChange, change string) (pick []keys.StagedChange, end bool, err error) {
	if p.Republish {
		if len(staged) > 0 {
			return nil, false, errOtherChanges
		}
		return nil, false, nil
	}
	pick, err = choose(staged, change)
	return pick, err == nil && len(pick) == 0, err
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
}

func (p Publisher) classify(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan) (classified, error) {
	head := pl.head.Doc()
	staged, err := s.StagedChanges(head)
	if err != nil {
		return classified{}, err
	}
	over, err := p.overHead(ctx, paths, service, s, pl.read, pl.head, nil, false)
	if err != nil {
		return classified{}, err
	}
	edit, err := policy.EditsBeyondKeys(head, over.out.Doc)
	if err != nil {
		return classified{}, err
	}
	if edit {
		staged = append(staged, policyEdit)
	}
	if p.gainSealKey(ctx, paths, s, head) {
		staged = append(staged, sealKey)
	}
	return classified{staged: staged, over: over}, nil
}

var (
	policyEdit = keys.StagedChange{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit}
	sealKey    = keys.StagedChange{ID: keys.SealKeyID, Kind: keys.KindSealKey}
)

// keptChanges are the staged changes that a run lists around the pair that an earlier run kept, and the ones that the pair
// carries. The pair is not compiled again, so its `policy-edit` is its own and its `seal-key` is what the state records, which
// asks no helper.
func keptChanges(s keys.State, head, pair policydoc.Doc, removal bool) (staged, carried []keys.StagedChange, err error) {
	if staged, err = s.StagedChanges(head); err != nil {
		return nil, nil, err
	}
	if removal {
		return removalChanges(staged, head, pair)
	}
	if sealOnly(s, head, pair) {
		return append(staged, sealKey), []keys.StagedChange{sealKey}, nil
	}
	edit, err := policy.EditsBeyondKeys(head, pair)
	if err != nil {
		return nil, nil, err
	}
	if edit {
		staged = append(staged, policyEdit)
	}
	carried = slices.Clone(staged)
	if s.SealKeyStaged(head) {
		staged = append(staged, sealKey)
	}
	return staged, carried, nil
}

func removalChanges(staged []keys.StagedChange, head, pair policydoc.Doc) ([]keys.StagedChange, []keys.StagedChange, error) {
	carried, err := keys.RemovedChanges(head, pair)
	if err != nil {
		return nil, nil, err
	}
	edit, err := policy.EditsBeyondKeys(head, pair)
	if err != nil {
		return nil, nil, err
	}
	if edit {
		carried = append(carried, policyEdit)
	}
	return slices.Concat(staged, carried), carried, nil
}

// PublishApp is `tilism publish --json [--change ID | --republish]`: it publishes exactly the staged changes that [choose] names,
// or with p.Republish renews the head, behind the helper's 1 approval, and never asks a question. A pair that an earlier run kept
// is sent first, before anything is classified or chosen, and nothing new is signed. Otherwise nothing is signed before [choose]
// has returned, and a key that shows the owner nothing refuses at the gate.
func (p Publisher) PublishApp(ctx context.Context, change string) (AppResult, error) {
	if err := checkLife(p.Life); err != nil {
		return AppResult{}, err
	}
	app := p
	app.Admin.Out, app.Admin.Terminal, app.report = io.Discard, false, newAppReport()
	var res AppResult
	err := app.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		res, err = app.publishApp(ctx, paths, s, change)
		return err
	})
	return res, err
}

func (p Publisher) appForm() bool { return p.report != nil }

// publishApp is [Publisher.PublishApp] under the owner lock.
func (p Publisher) publishApp(ctx context.Context, paths localstate.Paths, s *keys.State, change string) (AppResult, error) {
	// The recovery key file that a call passes opens before anything signs, so that another key's file or a wrong passphrase
	// costs the owner no approval.
	admin, err := p.Admin.WithCallRecoveryKey(*s, p.RecoveryKey)
	if err != nil {
		return AppResult{}, err
	}
	p.Admin = admin
	service, err := s.Service()
	if err != nil {
		return AppResult{}, err
	}
	later, err := laterState(*s)
	if err != nil {
		return AppResult{}, err
	}
	switch {
	case !later && p.Republish:
		return AppResult{}, ErrNoHeadToRenew
	case !later && change != "":
		return AppResult{}, notStaged(change)
	}
	pl, adopted, err := p.readyPlan(ctx, paths, service, s, later)
	if err != nil {
		return AppResult{}, err
	}
	if adopted {
		return p.published(s, policydoc.Doc{}, nil, nil), nil
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	var staged, pick []keys.StagedChange
	if later {
		switch kept, err := changes.Read(ctx, file); {
		case err == nil:
			return p.publishKept(ctx, paths, service, s, pl, file, kept)
		case !errors.Is(err, fs.ErrNotExist):
			return AppResult{}, err
		}
		cl, err := p.classify(ctx, paths, service, s, pl)
		if err != nil {
			return AppResult{}, err
		}
		staged = cl.staged
		var end bool
		pick, end, err = p.pickFor(staged, change)
		switch {
		case errors.Is(err, errOtherChanges):
			return p.report.result(AppResult{Changes: staged, Waiting: WaitOtherChanges}, pl.head.Doc()), nil
		case err != nil:
			return AppResult{}, err
		case end:
			return p.report.result(AppResult{}, pl.head.Doc()), nil
		}
		if err = runnable(pick); err != nil {
			return AppResult{}, err
		}
		if p.afterClassifyOverride != nil {
			p.afterClassifyOverride()
		}
		pl.compile = p.compilePick(ctx, paths, service, s, pl, cl, pick)
	}
	pub, err := p.pair(ctx, paths, file, s, pl)
	switch {
	case errors.Is(err, ErrChangeWaits):
		return p.report.result(AppResult{Changes: staged, Waiting: WaitCoSigners}, pl.head.Doc()), nil
	case errors.Is(err, errNothing):
		return AppResult{}, errors.New("the staged changes compile to the head's own policy, so nothing was signed")
	case err != nil:
		return AppResult{}, err
	}
	return p.sendApp(ctx, paths, service, s, file, pub, pl, staged, pick, unpicked(staged, pick))
}

// publishKept sends the pair that an earlier run kept first, whatever is staged and whatever `--change` names, so nothing is
// classified, chosen or signed. A pair that owes its agent's revocation has it paid before anything else
// ([Publisher.settleOwed]). A pair that the head moved away from can never land, so it is removed with its documents before
// anything asks the owner.
func (p Publisher) publishKept(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, file string, kept changes.Change) (AppResult, error) {
	removal, err := p.settleOwed(ctx, paths, s, file, &kept)
	if err != nil {
		return AppResult{}, err
	}
	res, err := p.sendKept(ctx, paths, service, s, pl, file, kept)
	if pl.ownerChange == kept.OwnerChange {
		return res, removal.end(res, err)
	}
	removal.tell(p.Admin.Err)
	return res, err
}

func (p Publisher) sendKept(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, file string, kept changes.Change) (AppResult, error) {
	moved, err := pairHeadMoved(pl.head, kept.Pair)
	if err != nil {
		return AppResult{}, err
	}
	if moved {
		grants, err := keptGrants(kept)
		if err != nil {
			return AppResult{}, err
		}
		if err := p.dropDeadPair(paths, file, grants); err != nil {
			return AppResult{}, err
		}
		return p.headMoved(ctx, paths, service, s, pl.read, pl.head, nil)
	}
	pair, err := kept.Doc()
	if err != nil {
		return AppResult{}, err
	}
	staged, carried, err := keptChanges(*s, pl.head.Doc(), pair, removalPair(*s, kept))
	if err != nil {
		return AppResult{}, err
	}
	pub, err := p.keptChange(ctx, file, *s, pl, kept)
	switch {
	case errors.Is(err, ErrChangeWaits):
		return p.report.result(AppResult{Changes: staged, Waiting: WaitCoSigners}, pl.head.Doc()), nil
	case err != nil:
		return AppResult{}, err
	}
	return p.sendApp(ctx, paths, service, s, file, pub, pl, staged, carried, p.leftAfterKept(paths, service, s, pl, staged, carried))
}

type leftFunc func(ctx context.Context) []keys.StagedChange

func unpicked(staged, pick []keys.StagedChange) leftFunc {
	return func(context.Context) []keys.StagedChange {
		return slices.DeleteFunc(slices.Clone(staged), func(c keys.StagedChange) bool {
			return slices.ContainsFunc(pick, func(d keys.StagedChange) bool { return d.ID == c.ID })
		})
	}
}

func (p Publisher) leftAfterKept(paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, staged, carried []keys.StagedChange) leftFunc {
	before := unpicked(staged, carried)
	return func(ctx context.Context) []keys.StagedChange {
		head, _, _, err := p.followHead(ctx, paths, service, s, pl.read)
		var left []keys.StagedChange
		if err == nil {
			left, err = p.stagedOn(ctx, paths, service, s, pl.read, head, before(ctx))
		}
		if err != nil {
			say(p.Admin.Err, "tilism: the changes that are still staged could not be looked up after the publish, so only those that were staged before it are listed: %v\n", err)
			return before(ctx)
		}
		return left
	}
}

// sendApp sends the policy and then the grants documents. Once the coordinator holds the policy, an error of its grants
// documents is 1 line on Err and the result is a success, because the next run sends what this device holds.
func (p Publisher) sendApp(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, file string, pub publication, pl plan, staged, pick []keys.StagedChange, left leftFunc) (AppResult, error) {
	doc, err := p.sendPolicy(ctx, service, paths, s, file, pub, pl)
	var dead *deadPair
	switch {
	case errors.As(err, &dead):
		return p.headMoved(ctx, paths, service, s, pl.read, dead.head, staged)
	case err != nil:
		return AppResult{}, err
	}
	if _, err := p.sendGrants(ctx, service, paths, s, doc, pub, pl.call); err != nil {
		say(p.Admin.Err, "tilism: %v\n", err)
	}
	// The app's copy has no terminal, so the review signs only what the change approved, through the helper's own prompt, and
	// leaves every other record for `tilism key review --json`.
	p.retireDropped(ctx, paths, s, pub.approved)
	return p.published(s, doc, left(ctx), pick), nil
}

func (p Publisher) headMoved(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Parsed, before []keys.StagedChange) (AppResult, error) {
	staged, err := p.stagedOn(ctx, paths, service, s, read, head, before)
	if err != nil {
		return AppResult{}, err
	}
	return p.report.result(AppResult{Changes: staged, Waiting: WaitHeadMoved}, head.Doc()), nil
}

// stagedOn finds the staged changes on head again. `policy-edit` is policy.yaml compiled over head, because another device may
// have published the same edit.
func (p Publisher) stagedOn(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Parsed, before []keys.StagedChange) ([]keys.StagedChange, error) {
	staged, err := s.StagedChanges(head.Doc())
	if err != nil {
		return nil, err
	}
	edit := slices.ContainsFunc(before, func(c keys.StagedChange) bool { return c.ID == keys.PolicyEditID })
	over, err := p.overHead(ctx, paths, service, s, read, head, nil, false)
	if err == nil {
		var beyond bool
		if beyond, err = policy.EditsBeyondKeys(head.Doc(), over.out.Doc); err == nil {
			edit = beyond
		}
	}
	if err != nil {
		say(p.Admin.Err, "tilism: policy.yaml could not be compiled over the new head, so its edit is listed as the run found it before: %v\n", err)
	}
	if edit {
		staged = append(staged, policyEdit)
	}
	if s.SealKeyStaged(head.Doc()) {
		staged = append(staged, sealKey)
	}
	return staged, nil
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

func (p Publisher) published(s *keys.State, doc policydoc.Doc, left, pick []keys.StagedChange) AppResult {
	res := AppResult{Changes: pick}
	if len(left) > 0 {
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
