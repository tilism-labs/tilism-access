package publish

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// The stops of a sign-in join's walk after the match that a rerun can clear with no act of the owner's.
const (
	signinStopWaitingPublish = "waiting-publish"
	signinStopWaitingFollow  = "waiting-follow"
)

// matched records the match before anything else, so that a rerun takes no input again, and then takes the baseline
// ([signinRun.takeBaseline]).
func (r signinRun) matched(ctx context.Context) error {
	r.rec.Matched = true
	if err := join.WriteSigninJoin(r.in.Paths.Owner, r.rec); err != nil {
		return err
	}
	return r.takeBaseline(ctx, false)
}

// takeBaseline takes the head that the request committed to as this device's first baseline, and runs only for a record that is Matched, because
// the anchor is the coordination service's word until the confirmation matched. A head that does not hold the device yet is `waiting-publish`, a
// walk that a rerun can retry is `waiting-follow`, and a chain that the committed head is not on ends `off-chain`.
func (r signinRun) takeBaseline(ctx context.Context, rerun bool) error {
	owner := r.in.Paths.Owner
	s, err := keys.Load(owner)
	if err != nil {
		return err
	}
	rec := &signinBaselineRecord{r: r}
	if s.Published {
		return rec.joined(ctx, s)
	}
	if err := keys.RecordJoinAccount(owner, keys.Account{Tenant: r.rec.Tenant, URL: r.rec.URL, Pin: r.rec.Pin}); err != nil {
		return err
	}
	anchor, err := r.rec.Anchor()
	if err != nil {
		return err
	}
	req, err := agentdoc.DecodeJoinRequest(r.rec.Request)
	if err != nil {
		return err
	}
	walk, err := r.p.newDeviceWalk(ctx, r.in.Paths, deviceNamed(r.rec.Label, req.Key, req.Kind, req.ReadKey, req.SealKey), anchor)
	if err != nil {
		return err
	}
	admin, err := r.p.Admin.SigningGate(ctx, s)
	if err != nil {
		return err
	}
	// The signer holds the committed head as its anchor, because only a signer that read the confirmation itself gets
	// here.
	held, _, err := askHeld(admin)
	if err != nil {
		return err
	}
	if held, err = heldFor(held, anchor, rerun); err != nil {
		return err
	}
	b := newDeviceBaseline{p: r.p, in: r.in, admin: admin, held: held, key: r.key, steps: runSteps, record: rec}
	w := b.followSigner(ctx, walk, walk.once(ctx))
	if w.holds {
		return b.joined(ctx, walk, w)
	}
	switch {
	case w.offChain:
		return rec.r.end(join.SigninEndOffChain, errSigninOffChain)
	case w.err == nil || coordinator.Unauthenticated(w.err):
		return r.show(signinJoinRunDoc{Stop: signinStopWaitingPublish}, nil)
	case w.retry != "":
		retry := w.retry
		return r.show(signinJoinRunDoc{Retry: &retry, Stop: signinStopWaitingFollow}, w.err)
	}
	return w.err
}

func runSteps(steps ...step) error {
	for _, s := range steps {
		if err := s.do(); err != nil {
			return err
		}
	}
	return nil
}

type signinBaselineRecord struct {
	r signinRun
}

func (b *signinBaselineRecord) keyListSig() []byte { return b.r.rec.KeyListSig }

func (b *signinBaselineRecord) keepKeyListSig(sig []byte) error {
	b.r.rec.KeyListSig = sig
	return join.WriteSigninJoin(b.r.in.Paths.Owner, b.r.rec)
}

func (b *signinBaselineRecord) refusedForGood(err error) error {
	return b.r.end(join.SigninEndRefused, err)
}

func (b *signinBaselineRecord) joined(ctx context.Context, s keys.State) error {
	if s.Head == nil {
		return errNoJoinedHead
	}
	if err := b.r.p.settleJoined(ctx, b.r.in.Paths, &s, false); err != nil {
		return err
	}
	return b.r.end(join.SigninEndJoined, nil)
}

var errSigninOffChain = errors.New("the policy that this device's request named is not on your account's chain, so this device took no policy from this join")
