package publish

import (
	"context"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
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
			b := r.baseline(key, rec)
			if w = b.followSigner(ctx, walk, w); w.holds {
				return b.joined(ctx, walk, w)
			}
		}
		if w.offChain {
			return r.offChain(key, rec, w.forkAt, w.forkBy)
		}
		now := r.p.Admin.Now()
		if end == "" && inviteWaitEnded(rec.Expires, now) {
			end = endExpired
		}
		switch {
		case ownersToClear(w, end != ""):
			return w.err
		case end == endCancelled:
			return r.ended(key, rec, end, nil)
		case end != "":
			return r.ended(key, rec, end, w.err)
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

// walkedTo shows doc, the document that a walk of step 7 ends at, and ends the run at exit 3. In the app's form the reason of
// refusal, when not nil, is 1 `tilism:` line on stderr beside the document.
func (r deviceJoinRun) walkedTo(doc deviceJoinDoc, refusal error) error {
	if err := r.start.show(doc, refusal); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// offChain records that rec's device is off the owner's chain from forkAt by the side forkBy and prints that end. The end is
// final, so every rerun prints it again from the record.
func (r deviceJoinRun) offChain(key keys.Key, rec join.DeviceJoinRecord, forkAt uint64, forkBy string) error {
	rec.ForkAt, rec.ForkBy = forkAt, forkBy
	return r.ended(key, rec, endOffChain, nil)
}

func (r deviceJoinRun) walker(ctx context.Context, rec join.DeviceJoinRecord) (deviceWalk, error) {
	device, err := deviceOfJoin(rec)
	if err != nil {
		return deviceWalk{}, err
	}
	return r.p.newDeviceWalk(ctx, r.in.Paths, device, r.start.token.JoinAnchor())
}

func (p Publisher) newDeviceWalk(ctx context.Context, paths localstate.Paths, device policy.Device, anchor join.Anchor) (deviceWalk, error) {
	s, err := loadState(paths.Owner)
	if err != nil {
		return deviceWalk{}, err
	}
	service, err := s.Service()
	if err != nil {
		return deviceWalk{}, causedBy(stopState, err)
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return deviceWalk{}, err
	}
	tokens, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		// A locked read key is [LockedOut], which exits 77 with no document, so no id of it is ever read.
		return deviceWalk{}, causedBy(stopSigner, err)
	}
	return deviceWalk{
		v: v, fetch: fetcher(service, s.Tenant, tokens.Read), device: device, anchor: anchor, now: p.Admin.Now,
		service: service, call: tokens.Call,
	}, nil
}

// deviceOfJoin is the device that rec's join brings, with `seal_key` empty when the join has none. The join is this device's
// own, so it is read as it is.
func deviceOfJoin(rec join.DeviceJoinRecord) (policy.Device, error) {
	j, err := agentdoc.DecodeDeviceJoin(rec.Join)
	if err != nil {
		return policy.Device{}, causedBy(stopState, err)
	}
	return deviceNamed(rec.Label, j.Key, j.Kind, j.ReadKey, j.SealKey), nil
}

type deviceWalk struct {
	v       sigdoc.Verifier
	fetch   policydoc.Fetch
	device  policy.Device
	anchor  join.Anchor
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
	forkBy   string
	err      error
	retry    string
	atOnce   bool
}

// once walks from the anchor to the newest head that the service serves, and no key that the anchor or a fetched version
// names is trusted short of that head. Each walk starts from a store that holds only the anchor, because a walk that failed
// leaves its store at the last version that verified.
func (w deviceWalk) once(ctx context.Context) walked {
	version, hash := w.anchor.Version, w.anchor.Hash
	kept := newKeptFetch(w.fetch, version)
	anchor, _, err := join.AnchorAt(ctx, kept.get, version, hash)
	var head policydoc.Parsed
	store := &memoryStore{saved: policydoc.Saved{Anchor: anchor}}
	if err == nil {
		head, err = join.FollowFrom(ctx, w.v, kept.get, store, anchor, w.anchor.Tenant, w.now())
	}
	if err != nil {
		var served policydoc.Signed
		if kept.kept != nil {
			served = *kept.kept
		}
		forkAt, off := join.OffChain(err, served, w.anchor)
		retry, _ := followRetry(err)
		return walked{offChain: off, forkAt: forkAt, forkBy: forkByAnchor, err: err, retry: retry}
	}
	return walked{holds: holdsDevice(head.Doc(), w.device), head: head, signed: store.saved.Signed}
}
