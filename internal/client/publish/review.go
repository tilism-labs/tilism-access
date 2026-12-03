package publish

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// maxRetireRecords is the most owner records that 1 run signs, each naming at most the 256 records that [bundle.PackRetires]
// fills a group with: [recordsPerCall], or what a test sets.
func (p Publisher) maxRetireRecords() int { return cmp.Or(p.retireRecordsOverride, recordsPerCall) }

// ReviewAnswer is the flags of `key review --json` that answer an offer: Offer is the hash that `--offer` gives, "" for none,
// and Retire the IDs of `--retire`, or the 1 word "all".
type ReviewAnswer struct {
	Offer  string
	Retire []string
}

// reviewInput is what the caller of [Publisher.reviewDrops] passes. approved is the change's approval ([approvedByChange]),
// which only the publish that completes the change holds, and answer is nil for a run that asks at a terminal or asks
// nothing.
type reviewInput struct {
	publish  bool
	approved map[string]bool
	answer   *ReviewAnswer
}

// Review is `tilism key review [--json]`: the review after a drop, run on its own. With answer nil it asks at the terminal,
// and with an answer it asks nothing. doc is nil when the owner lock or the state could not be opened, and otherwise its
// `stop` names the cause of err.
func (p Publisher) Review(ctx context.Context, answer *ReviewAnswer) (*ReviewDoc, error) {
	run := p
	if answer != nil {
		run.Admin.Out, run.Admin.Terminal = io.Discard, false
	} else if err := p.needTerminal("the review asks which records to retire", "tilism key review"); err != nil {
		return nil, err
	}
	var doc *ReviewDoc
	err := run.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		d, err := run.reviewDrops(ctx, paths, s, reviewInput{answer: answer})
		doc = &d
		return err
	})
	if doc != nil && err != nil {
		stop := stopOf(err)
		doc.Stop = &stop
	}
	return doc, err
}

// errReviewService is the review's `service` stop: a call that the coordination service failed, and a record that it
// refused, a Cap refusal included. Each step that calls the service marks its error with [reviewCall].
var errReviewService = errors.New("the coordination service failed a call of the review or refused its record")

// reviewCall marks err as [errReviewService] when it holds a call's error or a refusal of the coordination service, and
// returns err as it is otherwise, nil included. The mark is made here because the calls are shared with the recovery and
// `key revoke`, whose rules print `other` for a call's error that wraps no sentinel of theirs.
func reviewCall(err error) error {
	var (
		call    *connect.Error
		refused *recordRefused
	)
	if errors.As(err, &call) || errors.As(err, &refused) {
		return reviewServiceStop{err}
	}
	return err
}

type reviewServiceStop struct{ error }

func (s reviewServiceStop) Unwrap() error { return s.error }

func (reviewServiceStop) Is(target error) bool { return target == errReviewService }

// retireDropped is the review that follows a publish, under the owner lock that the publish holds. It never changes the
// publish's own result: a failure is said in 1 line and the review stays open. With no terminal and nothing approved it asks
// nothing and says in 1 line that `tilism key review` runs the review.
func (p Publisher) retireDropped(ctx context.Context, paths localstate.Paths, s *keys.State, approved map[string]bool) {
	if !p.Admin.Terminal && len(approved) == 0 {
		// A file that can't be read owes nothing here, and tilism key review names it.
		if owed, _ := loadOwed(paths.Owner, p.maxOwed()); len(owed.Owed) > 0 {
			say(p.Admin.Err, "This device owes the review of the keys that were dropped, which needs a terminal. Run tilism key review to see the records that they signed.\n")
		}
		return
	}
	if _, err := p.reviewDrops(ctx, paths, s, reviewInput{publish: true, approved: approved}); err != nil {
		say(p.Admin.Err, "Tilism Access did not finish the review of the keys that were dropped, which tilism key review runs again: %v\n", err)
	}
}

// reviewWaiting reports whether the review would wait at `choice` or `posting`, running its steps with nothing posted or
// signed. It saves s when it raises the grants floor, so the caller MUST hold the owner lock and pass the state that it read
// under it.
func (p Publisher) reviewWaiting(ctx context.Context, paths localstate.Paths, s *keys.State) (bool, error) {
	owed, err := loadOwed(paths.Owner, p.maxOwed())
	if err != nil || len(owed.Owed) == 0 {
		return false, err
	}
	r, err := p.openRetireRevocation(ctx, paths, s)
	if err != nil {
		return false, err
	}
	rv, err := r.examine(ctx, paths, owed, reviewInput{})
	if err != nil {
		return false, err
	}
	return len(rv.offered(false)) > 0 || rv.posting(), nil
}

// reviewDrops is 1 run of the review under the owner lock. The shown set is written before anything is signed, so a write
// that fails signs nothing, and a drop leaves the file only on a run that passes [review.done].
func (p Publisher) reviewDrops(ctx context.Context, paths localstate.Paths, s *keys.State, in reviewInput) (ReviewDoc, error) {
	// 1 reader holds the answers of the whole run, which [Publisher.confirmRetire] reads too.
	p.Admin.In = bufio.NewReader(p.Admin.In)
	var r revocation
	var err error
	if in.publish {
		// A publish that owes no review opens no key and asks nothing of the network.
		if owed, err := loadOwed(paths.Owner, p.maxOwed()); err != nil || len(owed.Owed) == 0 {
			return ReviewDoc{}, err
		}
		r, err = p.openRetireRevocation(ctx, paths, s)
	} else {
		r, err = p.openRevocation(ctx, paths, s, "")
		if err = reviewCall(err); err == nil {
			err = p.postUnposted(ctx, paths, r.service, s)
		}
	}
	if err != nil {
		return ReviewDoc{}, err
	}
	owed, err := loadOwed(paths.Owner, p.maxOwed())
	if err != nil || len(owed.Owed) == 0 {
		return ReviewDoc{}, err
	}
	rv, err := r.examine(ctx, paths, owed, in)
	if err != nil {
		return ReviewDoc{}, reviewCall(err)
	}
	return rv.answer(ctx, paths, in)
}

// openRetireRevocation uses the head that this device stored and that its owner state follows, so the run moves neither the
// follower nor the marks of a key that a revoke leaves. A head that is not that one, or that has lapsed, ends the run.
func (p Publisher) openRetireRevocation(ctx context.Context, paths localstate.Paths, s *keys.State) (revocation, error) {
	service, err := s.Service()
	if err != nil {
		return revocation{}, err
	}
	head, err := p.StateHead(ctx, paths, *s)
	if errors.Is(err, policydoc.ErrExpired) {
		err = fmt.Errorf("%w. %s", err, republishAdvice)
	}
	if err != nil {
		return revocation{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return revocation{}, err
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return revocation{}, err
	}
	return revocation{p: p, owner: paths.Owner, service: service, s: s, read: read, head: head, verifier: v}, nil
}

func (rv *review) offered(newOnly bool) []*reviewed {
	var out []*reviewed
	for _, x := range rv.records {
		if x.retire == retireOffered && (!newOnly || !x.earlier) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b *reviewed) int { return strings.Compare(a.id, b.id) })
	return out
}

func (rv *review) answer(ctx context.Context, paths localstate.Paths, in reviewInput) (ReviewDoc, error) {
	p := rv.r.p
	all := rv.offered(false)
	doc, err := rv.document(nil)
	if err != nil {
		return doc, err
	}
	rv.say(p.Admin.Err, in, doc)
	answered := len(all) == 0
	var chosen, shown []*reviewed
	switch {
	case in.answer != nil && in.answer.Offer == "":
	case in.answer != nil:
		if doc.Offer == nil || *doc.Offer != in.answer.Offer {
			return doc, nil
		}
		if chosen, err = pick(all, in.answer.Retire); err != nil {
			return doc, err
		}
		shown, answered = all, true
	default:
		approved := slices.DeleteFunc(slices.Clone(all), func(x *reviewed) bool { return !in.approved[x.id] })
		asked := rv.offered(in.publish)
		asked = slices.DeleteFunc(asked, func(x *reviewed) bool { return in.approved[x.id] })
		if len(asked) > 0 && p.Admin.Terminal {
			if chosen, err = rv.ask(asked); err != nil {
				return doc, err
			}
			shown, answered = asked, len(asked)+len(approved) == len(all)
		} else if len(asked) > 0 {
			say(p.Admin.Err, "%d records of the keys that were dropped wait for your answer. Run tilism key review to see them.\n", len(asked))
		}
		chosen = append(approved, chosen...)
	}
	rv.owed.Shown = rv.shownAfter(slices.Concat(shown, chosen))
	if err := rv.owed.save(paths.Owner, p.maxOwed()); err != nil {
		return doc, fmt.Errorf("nothing was signed, because the records that were shown could not be recorded: %w", err)
	}
	retired, signErr := rv.sign(ctx, chosen)
	doc, err = rv.document(retired)
	if in.answer != nil && in.answer.Offer != "" {
		doc.Offer = nil
		doc.WaitingFor = rv.waitingFor(nil)
	}
	if err = cmp.Or(signErr, err); err != nil {
		return doc, err
	}
	if done := rv.done(answered && rv.waiting == 0); len(done) > 0 {
		rv.owed = rv.owed.without(done)
		if err := rv.owed.save(paths.Owner, p.maxOwed()); err != nil {
			return doc, err
		}
	}
	return doc, nil
}

// pick is the records of all that `--retire` names: every one for "all". An ID that all lacks is the `other` stop, and
// nothing is signed.
func pick(all []*reviewed, retire []string) ([]*reviewed, error) {
	if slices.Equal(retire, []string{"all"}) {
		return all, nil
	}
	byID := make(map[string]*reviewed, len(all))
	for _, x := range all {
		byID[x.id] = x
	}
	var out []*reviewed
	for _, id := range retire {
		x, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("the record %s that --retire names is not in the offer, so nothing was signed", canon.Quote([]byte(id)))
		}
		out = append(out, x)
	}
	return out, nil
}

// ask is the terminal's question, after the description: all of asked, 1 by 1, or none, with no default.
func (rv *review) ask(asked []*reviewed) ([]*reviewed, error) {
	p := rv.r.p
	in := bufio.NewReader(p.Admin.In)
	say(p.Admin.Err, "Retire all %d records? [a]ll, [c]hoose one by one or [n]o: ", len(asked))
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	switch answer := strings.ToLower(strings.TrimSpace(line)); answer {
	case "a", "all":
		return asked, nil
	case "", "n", "no":
		say(p.Admin.Out, "Nothing was signed, and tilism key review offers these records again.\n")
		return nil, nil
	case "c", "choose":
	default:
		return nil, notAnAnswer(answer, "a, c or n")
	}
	var chosen []*reviewed
	for _, x := range asked {
		switch answer, err := p.readAnswer(in, "Retire the record "+x.id+"?", "y/N"); {
		case err != nil:
			return nil, err
		case answer == "y" || answer == "yes":
			chosen = append(chosen, x)
		case answer != "" && answer != "n" && answer != "no":
			return nil, notAnAnswer(answer, "y or n")
		}
	}
	return chosen, nil
}

// shownAfter is the shown set after this run, in ID order. A chosen record counts as shown, so that one that the run's
// cap leaves unsigned is not asked about again.
func (rv *review) shownAfter(shown []*reviewed) []shownRecord {
	before := map[string][]string{}
	for _, s := range rv.owed.Shown {
		before[s.ID] = s.Servers
	}
	now := map[string]bool{}
	for _, x := range shown {
		now[x.id] = true
	}
	var out []shownRecord
	for _, x := range rv.offered(false) {
		var servers []string
		for _, s := range x.on {
			if now[x.id] || slices.Contains(before[x.id], s) {
				servers = append(servers, s)
			}
		}
		if len(servers) > 0 {
			out = append(out, shownRecord{ID: x.id, Servers: servers})
		}
	}
	return out
}

// sign signs and posts the retire of chosen, at most [Publisher.maxRetireRecords] owner records, and returns the IDs of the
// owner records that the coordination service stored. It sets rv.waiting to the chosen records past that cap.
func (rv *review) sign(ctx context.Context, chosen []*reviewed) ([]string, error) {
	if len(chosen) == 0 {
		return nil, nil
	}
	targets := make([]retireTarget, len(chosen))
	for i, x := range chosen {
		targets[i] = retireTarget{Scope: names.ScopeTenant, Raw: x.raw}
	}
	groups, err := retireGroups(targets)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed: %w", err)
	}
	if limit := rv.r.p.maxRetireRecords(); len(groups) > limit {
		for _, g := range groups[limit:] {
			rv.waiting += len(g.ids)
		}
		groups = groups[:limit]
	}
	var signing []retireTarget
	for _, g := range groups {
		for _, raw := range g.named {
			signing = append(signing, retireTarget{Scope: g.scope, Raw: raw})
		}
	}
	if rv.waiting > 0 {
		say(rv.r.p.Admin.Err, "%d more records wait for the next tilism key review.\n", rv.waiting)
	}
	// postRetires packs signing into these same groups, in order, so its i-th stored owner record is groups[i].
	retired, err := rv.r.postRetires(ctx, signing)
	err = reviewCall(err)
	var stored []retireGroup
	named := 0
	for i, g := range groups {
		if i < len(retired) {
			stored, named = append(stored, g), named+len(g.ids)
		}
	}
	if named > 0 {
		say(rv.r.p.Admin.Out, "Retired %d records in %d owner records.\n", named, len(retired))
	}
	return retired, cmp.Or(err, rv.settle(stored))
}

// settle sorts the run's records again after its posts, so that its document says what landed: a record that a stored
// owner record retires leaves the records, and one whose retire this device holds unposted is `signed`.
func (rv *review) settle(stored []retireGroup) error {
	held, err := heldRetires(rv.r.owner, rv.r.s.Tenant)
	if err != nil {
		return err
	}
	ended := map[string]bool{}
	for _, g := range stored {
		for _, id := range g.ids {
			ended[id] = true
		}
	}
	rv.held = held
	rv.records = slices.DeleteFunc(rv.records, func(x *reviewed) bool { return ended[x.id] })
	for _, x := range rv.records {
		if x.retire == retireOffered && held[x.id] {
			x.retire, x.earlier = retireSigned, false
		}
	}
	return nil
}

// done are the drops whose reviews are done and leave the file: the run read the whole list, took an answer or offered
// nothing, and holds no retire that waits to post. A waiting retire keeps every drop, because a refusal of its post later
// puts its targets back in the pass to be offered again.
func (rv *review) done(answered bool) []owedDrop {
	if !answered || rv.skipped > 0 || rv.posting() {
		return nil
	}
	var out []owedDrop
	for i, o := range rv.owed.Owed {
		if len(rv.open[i]) == 0 {
			out = append(out, o)
		}
	}
	return out
}

func (rv *review) posting() bool {
	return slices.ContainsFunc(rv.records, func(x *reviewed) bool { return x.retire == retireSigned })
}

// approvedByChange is the change's approval: each listed agent record of c's plan whose every entry that still counts and
// acted under the head was carried, so that its retire ends nothing the owner did not see. A change that drops no key that
// signs records, or whose records could not be judged, approves none.
func approvedByChange(c *carry) map[string]bool {
	if c == nil {
		return nil
	}
	out := map[string]bool{}
	for _, d := range c.plan.Records {
		if d.Role == "agent" && !slices.ContainsFunc(d.Entries, func(e bundle.EntryVerdict) bool { return e.Counts && len(e.ActedOn) > 0 && !e.Carried }) {
			out[d.ID] = true
		}
	}
	return out
}
