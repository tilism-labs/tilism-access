package publish

import (
	"context"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// reveal records the first reveal's device and nonce before it shows anything, so a rerun shows the same code, and then shows
// the code at exit 3. A first reveal that fails its commitment ends `reveal-refused` with no code, and a run whose record holds
// a reveal takes no other. A failed read is the run's error, at exit 1.
func (r deviceJoinRun) reveal(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord) error {
	if rec.Approver != "" && r.scanGiven() {
		return r.swap(ctx, key, rec)
	}
	until := r.waitUntil(rec.Expires)
	w, err := r.calls.Wait(ctx, until, rec.Approver == "")
	switch {
	case err != nil:
		return r.refusedByService(key, rec, serviceStop(ctx, err))
	case w.Refused != nil:
		return r.ended(key, rec, endRevealRefused, nil)
	case w.State != ownerv1.InviteState_INVITE_STATE_UNSPECIFIED:
		return r.stateEnd(ctx, key, rec, w.State, until)
	case w.Device != "":
		take := func() error {
			rec.Approver, rec.Nonce = w.Device, w.Nonce
			return writeRecord(r.in.Paths.Owner, rec)
		}
		if err := r.steps(step{"reveal", take}); err != nil {
			return err
		}
	case inviteWaitEnded(rec.Expires, r.p.Admin.Now()):
		return r.follow(ctx, key, rec, until, endExpired)
	case rec.Approver == "":
		return r.waiting(key, rec, waitReveal)
	}
	return r.showCode(key, rec)
}

// waitUntil is --wait-s from now, or the end of the invite's wait when that is earlier, built from now so that it keeps the
// monotonic reading of a real clock. The bound counts from step 6, because a run waits only at steps 6 and 7.
func (r deviceJoinRun) waitUntil(expires uint64) time.Time {
	now := r.p.Admin.Now()
	bound := earliest(now.Add(time.Duration(r.in.DeviceJoin.WaitS)*time.Second), inviteWaitEnd(expires))
	return now.Add(bound.Sub(now))
}

// showCode prints the code of rec's reveal and ends the run at exit 3. The code is computed again on every run because
// the state keeps no code, and it reaches stdout alone, never an error.
func (r deviceJoinRun) showCode(key keys.Key, rec join.DeviceJoinRecord) error {
	doc, err := r.codeDoc(key, rec)
	if err != nil {
		return err
	}
	return r.print(doc)
}

func (r deviceJoinRun) codeDoc(key keys.Key, rec join.DeviceJoinRecord) (deviceJoinDoc, error) {
	code, err := r.start.token.Code(rec.Approver, r.start.keys.AdminPub, rec.Nonce)
	if err != nil {
		return deviceJoinDoc{}, err
	}
	payload, err := r.start.token.Payload(rec.Approver, code)
	if err != nil {
		return deviceJoinDoc{}, err
	}
	return codeDocOf(key, rec, code, payload), nil
}
