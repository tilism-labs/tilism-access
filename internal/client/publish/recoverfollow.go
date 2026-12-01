package publish

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The stops of [Publisher.afterFollow] that no other step gives. Each stop wraps exactly 1 of them, so that the mapper of
// the done document reads its id with errors.Is.
var (
	// errRecoverHeadBehind is a head below the record's open publish, other than the 1 version below it that a resend
	// needs, or that same head again after this run sent the publish.
	errRecoverHeadBehind = errors.New("the coordination service serves a head below a publish that the recovery record holds, so nothing was signed and the recovery is not finished, and a later run sends the recorded publish again")
	// errRecoverHelperForget is a signer helper whose baseline matches the bytes of the recorded recovery publish, so that
	// its `forget-first-publish` is the way on.
	errRecoverHelperForget = errors.New("the signer helper holds a baseline that this run can't go past, so nothing was signed and the recovery is not finished")
)

// resends is what 1 run of the app's recovery has already sent again, so that it sends each recorded publish at most once, and
// each grants document and cut record at most once after an answer. Once the run sends a recovery publish, recoveryStop stops
// any later step that would sign one, so the owner meets at most 1 approval of a recovery publish in 1 run.
type resends struct {
	publishHashes, answeredHashes map[string]bool
	noVerdict                     map[string]error
	recoveryStop                  error
}

// sentRecovery counts the recovery publish whose policy has hash as sent in this run, before its send, so that a send that
// fails still counts.
func (r *resends) sentRecovery(hash string) {
	r.sentPublish(hash)
	r.recoveryStop = errRecoverNoFurther
}

func (r *resends) sentPublish(hash string) {
	if r.publishHashes == nil {
		r.publishHashes = map[string]bool{}
	}
	r.publishHashes[hash] = true
}

func (r *resends) unverdicted(hash string, answer error) {
	if r.noVerdict == nil {
		r.noVerdict = map[string]error{}
	}
	r.noVerdict[hash] = answer
	r.recoveryStop = answer
}

func (r *resends) answered(hash string) {
	if r.answeredHashes == nil {
		r.answeredHashes = map[string]bool{}
	}
	r.answeredHashes[hash] = true
}

func (r *resends) unanswered(recorded []keys.RecordedGrants) []keys.RecordedGrants {
	var out []keys.RecordedGrants
	for _, g := range recorded {
		if !r.answeredHashes[g.Hash] {
			out = append(out, g)
		}
	}
	return out
}

// afterFollow is the 1 function that every run of the app's recovery takes after it follows the head. It passes the cut gate
// before a resent recovery publish and before it returns, and signs nothing: every send is of recorded bytes with their recorded
// signatures. The loop ends after at most 4 iterations.
func (p Publisher) afterFollow(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, dev deviceSigner, sent *resends) (appChoice, recoveryView, error) {
	matched := false
	for {
		view, err := p.followView(ctx, run, c, s, dev)
		if err != nil {
			return appChoice{}, recoveryView{}, err
		}
		step, err := p.takeRecord(ctx, run, c, s, view, sent)
		if err != nil {
			return appChoice{}, recoveryView{}, err
		}
		if step != stepOn {
			if c, err = p.chooseAppLost(ctx, run, nil); err != nil {
				return appChoice{}, recoveryView{}, err
			}
			if *s, err = keys.Load(run.paths.Owner); err != nil {
				return appChoice{}, recoveryView{}, err
			}
			continue
		}
		// A recovery baseline that the chain holds is the helper's recovery publish, which landed. The chain from its version
		// to the head is sent, so that the helper's window closes, and the helper is asked again, once in a call.
		if matched || !view.heldKnown || !view.held.Recovery {
			return c, view, nil
		}
		landed, err := view.onChain(ctx, view.held.Version, view.held.Hash)
		if err != nil || !landed {
			return c, view, err
		}
		chain, err := chainOf(ctx, run, c, s)
		if err != nil {
			return appChoice{}, recoveryView{}, err
		}
		if err := dev.followFrom(ctx, chain, view.held); err != nil {
			return appChoice{}, recoveryView{}, err
		}
		matched = true
	}
}

// takeRecord is 1 pass of steps 1 and 3 over the recovery record of s. It returns stepOn when the run goes on to its phase, or
// the publish that it sent again, after which the caller follows again.
func (p Publisher) takeRecord(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, at recoveryView, sent *resends) (stepKind, error) {
	if s.Recovery == nil || (s.Recovery.Drops == nil && s.Recovery.Publish == nil) {
		return stepOn, nil
	}
	r, err := p.appRevocation(run, s, c)
	if err != nil {
		return stepOn, err
	}
	if err := r.p.resendLandedGrants(ctx, run, r, at, sent); err != nil {
		return stepOn, err
	}
	step, err := p.takeDeadPublishes(ctx, run, s, at, sent)
	switch {
	case err != nil:
		return stepOn, err
	case step == stepOn:
		return stepOn, r.p.passCutGate(ctx, run, r, at, sent)
	}
	return step, p.resend(ctx, run, r, s, at, step, sent)
}

func chainOf(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State) (signer.Chain, error) {
	service, err := s.Service()
	if err != nil {
		return signer.Chain{}, err
	}
	return signerChain(ctx, c.v, fetcher(service, s.Tenant, run.tokens.Read), c.head, nil), nil
}

func (p Publisher) followView(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, dev deviceSigner) (recoveryView, error) {
	held, known, err := dev.follow(ctx)
	if err != nil {
		return recoveryView{}, err
	}
	chain, err := chainOf(ctx, run, c, s)
	if err != nil {
		return recoveryView{}, err
	}
	return recoveryView{head: c.head, chain: signer.LinksOf(chain), held: held, heldKnown: known}, nil
}

// takeDeadPublishes takes [stepOf] until it gives a step that is not a let-go, and lets go of each dead publish on the way:
// it says which and why, and saves, before the run goes on.
func (p Publisher) takeDeadPublishes(ctx context.Context, run appRecoverRun, s *keys.State, at recoveryView, sent *resends) (stepKind, error) {
	for {
		policies, err := loadRecordedPolicies(run.paths.Owner, *s.Recovery)
		if err != nil {
			return stepOn, err
		}
		step, err := stepOf(ctx, *s.Recovery, policies, at, p.Admin.Now(), sent)
		if err != nil || (step.kind != stepLetGoDrops && step.kind != stepLetGoPublish) {
			return step.kind, err
		}
		what, rest := "the recorded recovery publish", "and keeps the drops"
		if step.kind == stepLetGoDrops {
			what, rest = "the recorded publish of the drops", "and of any recovery publish built on it"
			s.LetGoDrops()
		} else {
			s.LetGoPublish()
		}
		if err := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, *s)); err != nil {
			return stepOn, fmt.Errorf("%s is dead, because %s, and the recovery record could not let go of it: %w", what, step.dead, err)
		}
		say(p.Admin.Err, "tilism: %s is dead, because %s, so the recovery record lets go of it %s\n", what, step.dead, rest)
		if s.Recovery == nil || (s.Recovery.Drops == nil && s.Recovery.Publish == nil) {
			return stepOn, nil
		}
	}
}

// resend sends the record's open publish again. A send that the coordination service did not refuse goes on, a timeout and a
// lost answer included, because only the chain says what it took. The error is a stop: a refusal, or a failure before the
// policy was sent.
func (p Publisher) resend(ctx context.Context, run appRecoverRun, r revocation, s *keys.State, at recoveryView, step stepKind, sent *resends) error {
	if step == stepResendDrops {
		return p.sendDrops(ctx, run, r, sent)
	}
	if err := r.p.passCutGate(ctx, run, r, at, sent); err != nil {
		return err
	}
	// A send with no verdict says nothing here: the follow after it finds the publish on the chain, or stops with that
	// answer, so the run says 1 line for it.
	if err := p.sendRecoveryPublish(ctx, run, s, *s.Recovery.Publish, sent); err != nil && !errors.Is(err, errAppRecoverNoVerdict) {
		return err
	}
	return nil
}

func (p Publisher) sayAnswer(answer error) {
	if answer != nil {
		say(p.Admin.Err, "tilism: %v. The run follows the head again, because only the chain says what the coordination service took\n", answer)
	}
}

// resendLandedGrants sends the recorded grants documents of a landed publish again in their order, skipping each that this run
// had an answer for. A refusal marks the server ([keys.State.MarkRefused]), is saved and the run goes on; any other error
// stops the run with the marks saved.
func (p Publisher) resendLandedGrants(ctx context.Context, run appRecoverRun, r revocation, at recoveryView, sent *resends) error {
	rec := r.s.Recovery
	var recorded []keys.RecordedGrants
	last := false
	switch head := at.head.Hash(); {
	case rec.Drops != nil && rec.Drops.Signed && head == rec.Drops.Hash:
		recorded, last = rec.Drops.Grants, rec.Publish == nil
	case rec.Publish != nil && head == rec.Publish.Hash:
		recorded, last = rec.Publish.Grants, true
	default:
		return nil
	}
	grants, err := recordedGrants(run.paths.Owner, sent.unanswered(recorded))
	if err != nil {
		return err
	}
	for i, g := range grants {
		_, err := p.sendOne(ctx, r.service, run.paths, r.s, g, at.head.Doc().Version, resendFrom(grants[i:], dropsGrants), r.read.Call)
		var refusal *refusedUpload
		switch {
		case errors.As(err, &refusal):
			p.report.refuse(g.server)
			p.dropGrants(run.paths, []signedGrants{g})
			if err := p.mark(run, r.s, func(s *keys.State) { s.MarkRefused(g.server, true) }); err != nil {
				return err
			}
			say(p.Admin.Err, "tilism: %v. The recovery goes on, and its report names %s, whose host signs nothing until a later publish ties it to the head\n", refusedGrants(g, refusal.why, resendFrom(grants[i:i+1], dropsGrants)), g.server)
		case err != nil:
			return err
		case last && slices.Contains(r.s.Recovery.Refused, g.server):
			if err := p.mark(run, r.s, func(s *keys.State) { s.MarkRefused(g.server, false) }); err != nil {
				return err
			}
		}
		sent.answered(g.hash)
	}
	return nil
}

// passCutGate posts each cut record of the signed drops once the chain holds them, and goes on only when the coordination
// service has answered each with a verdict. Before the chain holds the drops it posts nothing, so that a refused drops publish
// leaves no cut in force. A refusal is marked and saved and the run goes on, and a post with no verdict stops the run.
func (p Publisher) passCutGate(ctx context.Context, run appRecoverRun, r revocation, at recoveryView, sent *resends) error {
	if r.s.Recovery == nil {
		return nil
	}
	d := r.s.Recovery.Drops
	if d == nil || !d.Signed || d.Cuts == 0 {
		return nil
	}
	if landed, err := at.onChain(ctx, d.Version, d.Hash); err != nil || !landed {
		return err
	}
	var base *policydoc.Doc
	baseOf := func() (policydoc.Doc, error) {
		if base == nil {
			doc, err := p.policyAt(ctx, run, r, at, d.Version-1)
			if err != nil {
				return policydoc.Doc{}, err
			}
			base = &doc
		}
		return *base, nil
	}
	_, cuts := d.Split()
	for _, id := range cuts {
		if sent.answeredHashes[id] {
			continue
		}
		e, err := keys.RecoveryEntry(run.paths.Owner, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		postErr := r.post(ctx, record{entry: e})
		var refusal *recordRefused
		refused := errors.As(postErr, &refusal)
		if postErr != nil && !refused {
			return fmt.Errorf("the cut record %s of the drops: %w", id, postErr)
		}
		sent.answered(id)
		if !refused && r.s.Recovery.CutRefused == nil {
			continue
		}
		doc, err := baseOf()
		if err != nil {
			return err
		}
		cut, err := refusedCutOf(doc, e.GetObject())
		if err != nil {
			return err
		}
		if err := p.mark(run, r.s, func(s *keys.State) { s.MarkCutRefused(cut, refused) }); err != nil {
			return err
		}
		if !refused {
			continue
		}
		if cut.Field != keys.CutFieldAgents {
			say(p.Admin.Err, "tilism: the cut record %s of the drops: %v. The recovery goes on, and its report names the key, which still works on any host that refuses the drops\n", id, refusal)
			continue
		}
		_, next, err := keys.RecoveryPolicy(run.paths.Owner, d.Version, d.Hash)
		if err != nil {
			return err
		}
		_, agents := agentsPairOf(doc, next, time.Time{})
		say(p.Admin.Err, "tilism: the coordination service refused the record that ends the certificates of the removed keys of %s: %v, so their certificates end at their own expiry. The removal goes on\n", agentCount(agents), refusal)
	}
	return nil
}

// postAll posts the recorded records ids in their order and stops at the first that the coordination service does not store or
// hold already. It posts the records that go before the drops' policy, which the policy waits on. A rerun signs nothing,
// because the record holds their signatures.
func (r revocation) postAll(ctx context.Context, dir string, ids []string) error {
	for _, id := range ids {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		if err := r.post(ctx, record{entry: e}); err != nil {
			return fmt.Errorf("the record %s of the drops: %w", id, err)
		}
	}
	return nil
}

// mark changes a mark of s by change and saves it, so that the mark is on disk before the run goes on.
func (p Publisher) mark(run appRecoverRun, s *keys.State, change func(*keys.State)) error {
	change(s)
	return keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, *s))
}

// policyAt is the policy of the chain of at at version, held to the hash that the chain's links give that version, so
// that it is the document that this device verified.
func (p Publisher) policyAt(ctx context.Context, run appRecoverRun, r revocation, at recoveryView, version uint64) (policydoc.Doc, error) {
	want, err := at.chain.Hash(ctx, version)
	if err != nil {
		return policydoc.Doc{}, err
	}
	served, ok, err := fetcher(r.service, r.s.Tenant, run.tokens.Read)(ctx, version)
	switch {
	case err != nil:
		return policydoc.Doc{}, err
	case !ok || policydoc.Hash(served.Doc) != want:
		return policydoc.Doc{}, fmt.Errorf("%w: the coordination service serves another policy at version %d than the chain that this device followed", signer.ErrServedOffChain, version)
	}
	draft, err := policydoc.ParseDraft(served.Doc)
	if err != nil {
		return policydoc.Doc{}, err
	}
	return draft.DraftDoc(), nil
}

// refusedCutOf is the mark of the cut record object against base: a revoke of 1 admin key names its field, label and
// fingerprint, of 1 break-glass key its field and fingerprint, and a removal's cut names no key.
func refusedCutOf(base policydoc.Doc, object []byte) (keys.RefusedCut, error) {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, object)
	if err != nil {
		return keys.RefusedCut{}, fmt.Errorf("a recorded cut record: %w", err)
	}
	rev, _ := draft.DraftRevocation()
	if rev.Add.Len() == 1 {
		for _, t := range rev.Add.All() {
			fp, err := entryFingerprint(t.Key)
			if err != nil {
				return keys.RefusedCut{}, err
			}
			for _, k := range base.AdminKeys.All() {
				if names.SameKey(k.Key, t.Key) {
					return keys.RefusedCut{Field: keys.CutFieldAdmin, Label: k.Label, Fingerprint: fp}, nil
				}
			}
			for _, line := range base.BreakGlass.All() {
				if names.SameKey(line, t.Key) {
					return keys.RefusedCut{Field: keys.CutFieldBreakGlass, Fingerprint: fp}, nil
				}
			}
		}
	}
	return keys.RefusedCut{Field: keys.CutFieldAgents}, nil
}

type stepKind int

const (
	stepOn stepKind = iota
	stepLetGoDrops
	stepLetGoPublish
	stepResendDrops
	stepResendPublish
)

type followStep struct {
	kind stepKind
	dead string
}

type recordedPolicies struct{ drops, publish policydoc.Doc }

func loadRecordedPolicies(dir string, rec keys.Recovery) (recordedPolicies, error) {
	var out recordedPolicies
	if d := rec.Drops; d != nil && d.Signed {
		_, doc, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
		if err != nil {
			return recordedPolicies{}, err
		}
		out.drops = doc
	}
	if pub := rec.Publish; pub != nil {
		_, doc, err := keys.RecoveryPolicy(dir, pub.Version, pub.Hash)
		if err != nil {
			return recordedPolicies{}, err
		}
		out.publish = doc
	}
	return out, nil
}

// stepOf is step 1 against the recovery record rec for the follow at, and it sends and saves nothing. Dead drops take the
// recovery publish with them. On the head 1 version below the open publish, that publish is sent again once in a run, and
// every other head is a stop ([behindStop]).
func stepOf(ctx context.Context, rec keys.Recovery, policies recordedPolicies, at recoveryView, now time.Time, sent *resends) (followStep, error) {
	if d := rec.Drops; d != nil && d.Signed {
		landed, err := at.onChain(ctx, d.Version, d.Hash)
		if err != nil {
			return followStep{}, err
		}
		if !landed {
			if dead := deadOn(at, d.Version, policies.drops, now); dead != "" {
				return followStep{kind: stepLetGoDrops, dead: dead}, nil
			}
			if pub := rec.Publish; pub != nil {
				if dead := publishDead(at, *pub, policies.publish, now); dead != "" {
					return followStep{kind: stepLetGoPublish, dead: dead}, nil
				}
			}
			return openStep(rec, d.Version, d.Hash, stepResendDrops, at, sent)
		}
	}
	pub := rec.Publish
	if pub == nil {
		return followStep{}, nil
	}
	landed, err := at.onChain(ctx, pub.Version, pub.Hash)
	if err != nil || landed {
		return followStep{}, err
	}
	if dead := publishDead(at, *pub, policies.publish, now); dead != "" {
		return followStep{kind: stepLetGoPublish, dead: dead}, nil
	}
	if at.head.Doc().Version+1 == pub.Version && !pub.EachAlone && !sent.publishHashes[pub.Hash] {
		h := at.held
		switch {
		case !at.heldKnown:
			return followStep{}, fmt.Errorf("the signer helper does not take follow, though it signed the recorded recovery publish at version %d (%s) by sign-recovery-publish, so nothing was signed and the recovery is not finished", pub.Version, pub.Hash)
		case h.Version != pub.Version || h.Hash != pub.Hash:
			// publishDead let go of the publish on every other answer, so h is a policy at or above it that `follow` verified or
			// `sign-publish` stored, which no forget clears.
			return followStep{}, fmt.Errorf("%w. The helper holds a policy at version %d (%s) that it verified, and the record's recovery publish is version %d (%s), so a rerun goes on once the coordination service serves version %d or later", errRecoverHeadBehind, h.Version, h.Hash, pub.Version, pub.Hash, h.Version)
		}
	}
	return openStep(rec, pub.Version, pub.Hash, stepResendPublish, at, sent)
}

// openStep resends the open publish on the head 1 version below it, and stops on every other head or after the run sent it.
// Drops that this run sent and that left that head as it was stop as drops that did not land ([errAppRecoverLostHeld]),
// because that head holds the keys that they drop.
func openStep(rec keys.Recovery, version uint64, hash string, resend stepKind, at recoveryView, sent *resends) (followStep, error) {
	below := at.head.Doc().Version+1 == version
	matched := helperMatched(rec, at)
	switch {
	case below && !sent.publishHashes[hash]:
		return followStep{kind: resend}, nil
	case below && resend == stepResendDrops && !matched:
		return followStep{}, fmt.Errorf("%w. The drops at version %d (%s) were sent in this run, and the head is still version %d", errAppRecoverLostHeld, version, hash, at.head.Doc().Version)
	case below && sent.noVerdict[hash] != nil && !matched:
		return followStep{}, sent.noVerdict[hash]
	}
	return followStep{}, behindStop(rec, version, hash, at)
}

// helperMatched reports whether the helper answered `policy` at the recorded recovery publish that it signed by
// `sign-recovery-publish`, which it then matched from the recorded bytes, so that only its `forget-first-publish` lets a run
// past it.
func helperMatched(rec keys.Recovery, at recoveryView) bool {
	pub := rec.Publish
	return pub != nil && !pub.EachAlone && at.heldKnown && !at.held.Anchor && !at.held.Recovery && at.held.Version == pub.Version && at.held.Hash == pub.Hash
}

// behindStop is the stop of a head that the open publish can't be sent on, or that came back after the run sent it. It names
// the forget of the recovery publish when the helper matched it ([helperMatched]), and otherwise the head that the
// coordination service is behind on.
func behindStop(rec keys.Recovery, version uint64, hash string, at recoveryView) error {
	head := at.head.Doc().Version
	if helperMatched(rec, at) {
		return fmt.Errorf("%w. The coordination service serves version %d, and the helper matched the recorded recovery publish at version %d, so forget-first-publish %s in the helper is the way on", errRecoverHelperForget, head, rec.Publish.Version, rec.Publish.Hash)
	}
	return fmt.Errorf("%w. It serves version %d, and the record's first publish that the chain lacks is version %d (%s)", errRecoverHeadBehind, head, version, hash)
}

// publishDead is why the recorded recovery publish pub is dead on the follow at at the time now, or "" when it is not.
func publishDead(at recoveryView, pub keys.RecordedPublish, policy policydoc.Doc, now time.Time) string {
	if dead := deadOn(at, pub.Version, policy, now); dead != "" {
		return dead
	}
	h := at.held
	if pub.EachAlone || !at.heldKnown || at.head.Doc().Version >= pub.Version {
		return ""
	}
	switch {
	case h.None():
		return "the signer helper answers policy none, so it no longer holds it"
	case h.Anchor:
		return "the signer helper answers an anchor, so it no longer holds it"
	case h.Recovery && (h.Version != pub.Version || h.Hash != pub.Hash):
		return "the signer helper answers another recovery baseline, so it no longer holds it"
	case !h.Recovery && h.Version < pub.Version:
		return "the signer helper answers a policy below it, so it no longer holds it"
	}
	return ""
}

func deadOn(at recoveryView, version uint64, policy policydoc.Doc, now time.Time) string {
	head := at.head.Doc().Version
	switch {
	case now.Unix() >= policy.Expires:
		return "it has expired"
	case version <= head:
		return fmt.Sprintf("the chain holds another document at its version %d", version)
	case version-1 > head:
		return ""
	case at.head.Hash() != policy.Previous:
		return fmt.Sprintf("it follows another document than the one that the chain holds at version %d", version-1)
	}
	return ""
}
