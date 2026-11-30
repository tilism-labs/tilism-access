package publish

import (
	"context"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const walkEvery = 5 * time.Second

// follow walks the chain from the anchor every [walkEvery] until a verified head holds the device's keys and it ends `joined`,
// or the device is off the owner's chain. At until it prints `publish`, or `follow` with the retry word of a refusal that a
// rerun can retry. A signer's refusal that waits for the owner is `follow` at once, and any other refusal that only the owner
// clears ends the run at exit 1.
func (r deviceJoinRun) follow(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord, until time.Time, end string) error {
	walk, err := r.walker(ctx, rec)
	if err != nil {
		return err
	}
	for {
		w := walk.once(ctx)
		if w.holds {
			if w = r.followSigner(ctx, walk, w); w.holds {
				return r.joined(ctx, key, rec, walk, w)
			}
		}
		if w.offChain {
			return r.offChain(key, rec, w.forkAt)
		}
		now := r.p.Admin.Now()
		if end == "" && inviteWaitEnded(rec.Expires, now) {
			end = endExpired
		}
		switch {
		case ownersToClear(w, end != ""):
			return w.err
		case end == endCancelled:
			return r.walkedTo(deviceJoinDocOf(key, rec, "", end), nil)
		case end != "":
			return r.walkedTo(deviceJoinDocOf(key, rec, "", end), w.err)
		case w.atOnce || (!now.Before(until) && w.err != nil):
			return r.walkedTo(followDocOf(key, rec, w.retry), w.err)
		case !now.Before(until):
			return r.waiting(key, rec, waitPublish)
		}
		if err := r.pause(ctx, min(walkEvery, until.Sub(now))); err != nil {
			return err
		}
	}
}

// ownersToClear reports whether w's refusal is one that only the owner clears and that has no `retry` word, which ends the run
// at exit 1. Once the invite has ended, a refused read token is not, because the service's head need not hold the read key of
// a device whose invite ended.
func ownersToClear(w walked, ended bool) bool {
	if w.err == nil || w.retry != "" {
		return false
	}
	return !ended || !coordinator.Unauthenticated(w.err)
}

// walkedTo prints doc, the document that a walk of step 7 ends at, and ends the run at exit 3. The reason of refusal, when
// not nil, is 1 `tilism:` line on stderr beside the document.
func (r deviceJoinRun) walkedTo(doc deviceJoinDoc, refusal error) error {
	if refusal != nil {
		say(r.p.Admin.Err, "tilism: %v\n", refusal)
	}
	return r.print(doc)
}

// offChain records that rec's device is off the owner's chain from forkAt and prints that end. The end is final, so every
// rerun prints it again from the record.
func (r deviceJoinRun) offChain(key keys.Key, rec join.DeviceJoinRecord, forkAt uint64) error {
	rec.End, rec.ForkAt = endOffChain, forkAt
	if err := r.steps(step{"off-chain", func() error { return join.WriteDeviceJoin(r.in.Paths.Owner, rec) }}); err != nil {
		return err
	}
	return r.ended(key, rec, endOffChain)
}

func (r deviceJoinRun) walker(ctx context.Context, rec join.DeviceJoinRecord) (deviceWalk, error) {
	device, err := deviceOfJoin(rec)
	if err != nil {
		return deviceWalk{}, err
	}
	s, err := keys.Load(r.in.Paths.Owner)
	if err != nil {
		return deviceWalk{}, err
	}
	service, err := s.Service()
	if err != nil {
		return deviceWalk{}, err
	}
	v, err := r.p.verifier(ctx, r.in.Paths)
	if err != nil {
		return deviceWalk{}, err
	}
	tokens, err := r.p.Admin.OpenReadKey(ctx, r.in.Paths.Owner, s)
	if err != nil {
		return deviceWalk{}, err
	}
	return deviceWalk{
		v: v, fetch: fetcher(service, s.Tenant, tokens.Read), device: device, tok: r.start.token, now: r.p.Admin.Now,
		service: service, call: tokens.Call,
	}, nil
}

// deviceOfJoin is the device that rec's join brings, with `seal_key` empty when the join has none. The join is this device's
// own, so it is read as it is.
func deviceOfJoin(rec join.DeviceJoinRecord) (policy.Device, error) {
	j, err := agentdoc.DecodeDeviceJoin(rec.Join)
	if err != nil {
		return policy.Device{}, err
	}
	return deviceNamed(rec.Label, j.Key, j.Kind, j.ReadKey, j.SealKey), nil
}

type deviceWalk struct {
	v       sigdoc.Verifier
	fetch   policydoc.Fetch
	device  policy.Device
	tok     join.DeviceToken
	now     func() time.Time
	service *svc.Service
	call    coordinator.Signer
}

type walked struct {
	holds    bool
	head     policydoc.Parsed
	signed   policydoc.Signed
	offChain bool
	forkAt   uint64
	err      error
	retry    string
	atOnce   bool
}

// once walks from the token's anchor to the newest head that the service serves, and no key that the anchor or a fetched
// version names is trusted short of that head. Each walk starts from a store that holds only the anchor, because a walk that
// failed leaves its store at the last version that verified.
func (w deviceWalk) once(ctx context.Context) walked {
	version, hash := w.tok.Anchor()
	kept := newKeptFetch(w.fetch, version)
	anchor, _, err := join.AnchorAt(ctx, kept.get, version, hash)
	var head policydoc.Parsed
	store := &memoryStore{saved: policydoc.Saved{Anchor: anchor}}
	if err == nil {
		head, err = join.FollowFrom(ctx, w.v, kept.get, store, anchor, w.tok.Account().Tenant, w.now())
	}
	if err != nil {
		var served policydoc.Signed
		if kept.kept != nil {
			served = *kept.kept
		}
		forkAt, off := join.OffChain(err, served, w.tok)
		retry, _ := followRetry(err)
		return walked{offChain: off, forkAt: forkAt, err: err, retry: retry}
	}
	return walked{holds: holdsDevice(head.Doc(), w.device), head: head, signed: store.saved.Signed}
}
