package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// No refusal of steps 4 and 5 ever has a new join signed, because a join of other bytes after a stored one cancels the invite.
// [errJoinNotHeld] and [joinRefused] end a recorded join `refused` beside the document, and the others exit 1 with 1
// `tilism:` line alone.
var (
	// errJoinNotHeld is a join that the service refused while its invite is still open, or a recorded join whose ts has left
	// the service's 300-second window. Every rerun would send the same bytes.
	errJoinNotHeld    = errors.New("the coordination service refused this device's join and shows no join of it standing, and a join of other bytes would cancel the invite, so nothing new was signed. Check this device's clock. " + joinCancelThenRerun)
	errInviteApproved = errors.New("the invite is approved already, and no join of this device stood, so nothing was joined. " + joinRerunAfterExpires)
	errInviteTaken    = errors.New("the invite is approved already for another device's join, so nothing was joined or written. Make a new device invite on the inviting device and join with its token")
)

// The next steps of the ends of step 5 that record no `end`. Step 2 refuses a new token while the record has none, so
// each next step has a rerun of this join record an end first.
const (
	joinCancelThenRerun   = "Cancel the invite on the inviting device and run the same command once more, which ends this join, and then join with a new invite's token"
	joinRerunAfterExpires = "Run the same command again once the invite has expired, which ends this join, and then join with a new invite's token"
)

// joinRefused is a join that the service refused for a reason that every rerun meets again with the same bytes while the
// invite is open. A cancel ends that, because the service then refuses the invite key before it reads the join.
func joinRefused(r ownerv1.Refusal) error {
	return fmt.Errorf("the coordination service refused this device's join (%s), and a join of other bytes would cancel the invite, so nothing new was signed. %s", r, joinCancelThenRerun)
}

type deviceJoinRun struct {
	p     Publisher
	in    machine.SetupInput
	start deviceJoinStart
	calls *join.DeviceCalls
	// wrote is a test hook called after each write and send of step 5; an error from it ends the run there. It is nil in
	// every real run.
	wrote func(step string) error
	pause func(ctx context.Context, d time.Duration) error
}

// join ends at `cancelled` or `expired` with `join_sent` false before any write, and otherwise writes, in this order, the
// owner mode's mark, the keys, the account and the record, then the join's bytes and both signatures before it sends. An error
// before the record is written ends the run with that error alone, and a later one ends it with the document of a stop
// ([deviceJoinStart.stop]).
func (r deviceJoinRun) join(ctx context.Context, key keys.Key) error {
	rec := r.start.rec
	if r.start.ours {
		if !rec.Stood && inviteWaitEnded(rec.Expires, r.p.Admin.Now()) {
			return r.start.stop(r.in.Paths.Owner, key, rec, r.ended(key, rec, endExpired, nil))
		}
	} else {
		var end string
		var err error
		switch rec, key, end, err = r.first(ctx); {
		case err != nil:
			return err
		case end != "":
			// Step 4's end writes nothing: no record of this join exists, and the record of an earlier one stays as it is.
			return r.print(deviceJoinDocOf(key, rec, "", end))
		}
	}
	return r.start.stop(r.in.Paths.Owner, key, rec, r.stand(ctx, key, rec))
}

// first refuses an invite before any write when its label is not the one of the admin key that the state holds, and writes
// nothing for an invite that is cancelled or whose wait has ended. The record of an earlier invite stays until the whole
// write of this record goes over it.
func (r deviceJoinRun) first(ctx context.Context) (join.DeviceJoinRecord, keys.Key, string, error) {
	inv, state, err := r.calls.ReadInvite(ctx)
	if err != nil {
		return join.DeviceJoinRecord{}, keys.Key{}, "", err
	}
	tok := r.start.token
	acct := tok.Account()
	version, hash := tok.Anchor()
	rec := join.DeviceJoinRecord{
		Tenant: acct.Tenant, URL: acct.URL, Pin: acct.Pin, InviteID: tok.InviteID(), Label: inv.Label, Expires: inv.Expires,
		AnchorVersion: version, AnchorHash: hash, SignerFollows: r.start.signerFollows(),
	}
	// The document of a refused invite key names the device by the token's LABEL, which nothing trusts and which is never
	// recorded.
	key, err := r.p.Admin.JoinKey(ctx, cmp.Or(inv.Label, tok.Label()), r.start.keys, r.start.admin)
	if err != nil {
		return join.DeviceJoinRecord{}, keys.Key{}, "", err
	}
	switch end, err := r.inviteEnd(state, inv.Expires); {
	case err != nil:
		return join.DeviceJoinRecord{}, keys.Key{}, "", err
	case end != "":
		return rec, key, end, nil
	}
	if err := checkJoinLabel(r.start.state, inv.Label); err != nil {
		return join.DeviceJoinRecord{}, keys.Key{}, "", err
	}
	owner := r.in.Paths.Owner
	return rec, key, "", r.steps(
		step{"mark", func() error { return machine.SetState(r.in.Paths.Mode, machine.Owner, machine.Started) }},
		step{"keys", func() error { return r.start.saveKeys(ctx, owner, key) }},
		step{"account", func() error { return keys.RecordJoinAccount(owner, acct) }},
		step{"invite", func() error { return writeRecord(owner, rec) }},
	)
}

var errInviteOtherLabel = errors.New("the invite names another label than this device's admin key, so nothing was written")

// checkJoinLabel refuses an invite whose label is not the one under which s holds the device's admin key. A join that ended
// `expired` with `join_sent` true may already have that key in the owner's policy under the old label, so the run never
// relabels it.
func checkJoinLabel(s keys.State, label string) error {
	for _, k := range s.Keys {
		if k.Label != label {
			return fmt.Errorf("%w. The key is labelled %s, which an earlier invite gave it and the owner's policy may hold already. Make the new device invite for %s on the inviting device", errInviteOtherLabel, k.Label, k.Label)
		}
	}
	return nil
}

// inviteEnd is `cancelled`, `expired`, or "" for an invite that the join goes on to. A joined invite goes on too, because this
// device's join of other bytes then cancels the invite, as a leaked token should.
func (r deviceJoinRun) inviteEnd(state ownerv1.InviteState, expires uint64) (string, error) {
	//nolint:exhaustive // OPEN and JOINED go on to the join, and the wire's check refuses UNSPECIFIED
	switch state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		return endCancelled, nil
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		return endExpired, nil
	case ownerv1.InviteState_INVITE_STATE_APPROVED:
		return "", errInviteTaken
	}
	if inviteWaitEnded(expires, r.p.Admin.Now()) {
		return endExpired, nil
	}
	return "", nil
}

func inviteWaitEnded(expires uint64, now time.Time) bool {
	return !now.Before(inviteWaitEnd(expires))
}

func inviteWaitEnd(expires uint64) time.Time {
	return time.Unix(int64(expires), 0).Add(waitGrace) //nolint:gosec // G115: DecodeDeviceInvite holds expires to 2^53-1
}

// stand is step 5 from the first write that rec lacks, and then step 6. The join's bytes are recorded before they are signed
// so that every run sends the same bytes, and a rerun of a join that stood signs nothing and sends them again, which the
// service answers as a duplicate.
func (r deviceJoinRun) stand(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord) error {
	owner := r.in.Paths.Owner
	record := func(name string, set func() error) error {
		return r.steps(step{name, func() error {
			if err := set(); err != nil {
				return err
			}
			return writeRecord(owner, rec)
		}})
	}
	var err error
	if rec.Join == nil {
		if err := record("join", func() error { rec.Join, err = r.newJoin(key); return err }); err != nil {
			return err
		}
	}
	if rec.InviteSig == nil {
		if err := record("invite_sig", func() error { rec.InviteSig, err = r.start.token.InviteSig(rec.Join); return err }); err != nil {
			return err
		}
	}
	if rec.AdminSig == nil {
		if err := record("admin_sig", func() error { rec.AdminSig, err = r.adminSig(rec.Join); return err }); err != nil {
			return err
		}
	}
	var end join.JoinEnd
	entry := &commonv1.Entry{Object: rec.Join, Sigs: [][]byte{rec.InviteSig, rec.AdminSig}}
	// A REFUSAL_STALE shows that no send of these bytes stood, so its mark is written before a failed read's error ends the run.
	// The rerun can't learn it again, because the service then refuses its invite key.
	send := func() error {
		end, err = r.calls.SendJoin(ctx, entry)
		err = serviceStop(ctx, err)
		if end.Settled != ownerv1.Refusal_REFUSAL_STALE || rec.Stood || rec.Stale {
			return err
		}
		rec.Stale = true
		if werr := writeRecord(owner, rec); werr != nil {
			return errors.Join(err, werr)
		}
		return err
	}
	if err := r.steps(step{"send", send}); err != nil {
		return r.refusedByService(key, rec, err)
	}
	// A joined invite after a REFUSAL_WINDOW is this device's join only when a run marked it stood, because the service
	// refused the window before it compared the bytes.
	if end.State != ownerv1.InviteState_INVITE_STATE_JOINED || (end.Settled == ownerv1.Refusal_REFUSAL_WINDOW && !rec.Stood) {
		return r.notStood(ctx, key, rec, end)
	}
	if !rec.Stood {
		if err := record("stood", func() error { rec.Stood = true; return nil }); err != nil {
			return err
		}
	}
	return r.reveal(ctx, key, rec)
}

// refusedByService is err as the end `refused` when the service served an invite as other bytes than the token's
// ([join.ErrServedDeviceInvite]), which every rerun reads again, and err as it is otherwise.
func (r deviceJoinRun) refusedByService(key keys.Key, rec join.DeviceJoinRecord, err error) error {
	if errors.Is(err, join.ErrServedDeviceInvite) {
		return r.ended(key, rec, endRefused, err)
	}
	return err
}

func (r deviceJoinRun) notStood(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord, end join.JoinEnd) error {
	if end.Refused != ownerv1.Refusal_REFUSAL_UNSPECIFIED {
		return r.ended(key, rec, endRefused, joinRefused(end.Refused))
	}
	return r.stateEnd(ctx, key, rec, end.State, r.waitUntil(rec.Expires))
}

// stateEnd is the end of rec's join at an invite in a state that the reveal's wait does not wait on. After the join stood, a
// cancelled or ended invite still walks once, because a head that a later publish made can hold the device's keys whatever
// the invite reads.
func (r deviceJoinRun) stateEnd(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord, state ownerv1.InviteState, until time.Time) error {
	end := ""
	//nolint:exhaustive // the other states are no end of their own, and the cases below take them
	switch state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		end = endCancelled
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		end = endExpired
	}
	switch {
	case rec.Stood && (end != "" || state == ownerv1.InviteState_INVITE_STATE_APPROVED):
		return r.follow(ctx, key, rec, until, end)
	case end != "":
		return r.ended(key, rec, end, nil)
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return errInviteApproved
	}
	return r.ended(key, rec, endRefused, errJoinNotHeld)
}

// newJoin's `read_key` is the state's. Its `seal_key` is the signer's answer to `seal-pub`, or the state's for a signer that
// answers `unknown command`, which is the seal key that this CLI made for a key that it signs with, or none.
func (r deviceJoinRun) newJoin(key keys.Key) ([]byte, error) {
	s, err := loadState(r.in.Paths.Owner)
	if err != nil {
		return nil, err
	}
	readKey, err := names.KeyLine(s.ReadKey)
	if err != nil {
		return nil, causedBy(stopState, fmt.Errorf("the owner state holds no read key for this join: %w", err))
	}
	seal, err := r.start.admin.SealPub()
	switch {
	case errors.Is(err, signer.ErrSealPubUnsupported):
		seal = s.SealKey
	case err != nil:
		return nil, causedBy(stopSigner, fmt.Errorf("the signer did not answer with its seal key, so no join was made: %w", err))
	}
	return r.start.token.NewJoin(join.DeviceKeys{Key: r.start.keys.AdminPub, ReadKey: readKey, Kind: key.Kind, SealKey: seal}, r.p.Admin.Now())
}

// adminSig signs doc, the recorded join, through the gate. The device join's namespace needs no baseline, so the gate of a
// device that follows no policy signs it.
func (r deviceJoinRun) adminSig(doc []byte) ([]byte, error) {
	g := r.start.admin
	if err := g.Register(agentdoc.NamespaceDeviceJoin, doc); err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(g, agentdoc.NamespaceDeviceJoin, doc)
	if err != nil {
		return nil, causedBy(stopSigner, fmt.Errorf("the admin key did not sign the join, so it was not sent: %w", err))
	}
	return sig, nil
}

type step struct {
	name string
	do   func() error
}

func (r deviceJoinRun) steps(steps ...step) error {
	for _, s := range steps {
		if err := s.do(); err != nil {
			return err
		}
		if r.wrote != nil {
			if err := r.wrote(s.name); err != nil {
				return err
			}
		}
	}
	return nil
}

// ended records end in rec and prints the document of that end beside refusal at exit 3. The record keeps the end so that a
// new token tells a join that ended from one that still waits, and a rerun of this token goes on as before, so a later
// publish can still finish a join that ended `cancelled` or `expired`.
func (r deviceJoinRun) ended(key keys.Key, rec join.DeviceJoinRecord, end string, refusal error) error {
	rec.End = end
	if err := r.steps(step{end, func() error { return writeRecord(r.in.Paths.Owner, rec) }}); err != nil {
		return err
	}
	return r.walkedTo(deviceJoinDocOf(key, rec, "", end), refusal)
}

// waiting prints the document of rec waiting for waiting, and ends the run at exit 3.
func (r deviceJoinRun) waiting(key keys.Key, rec join.DeviceJoinRecord, waiting string) error {
	return r.print(deviceJoinDocOf(key, rec, waiting, ""))
}

// print shows doc and ends the run at exit 3, which every document but the done join's is.
func (r deviceJoinRun) print(doc deviceJoinDoc) error { return r.walkedTo(doc, nil) }

// joinKeyOf is the admin key of s that the join of rec recorded. A state that holds none of rec's label is refused, and the key
// returned with that refusal is [recordedKey]'s, so that the stop which ends the run still prints a document.
func joinKeyOf(s keys.State, rec join.DeviceJoinRecord) (keys.Key, error) {
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == rec.Label })
	if i < 0 {
		return recordedKey(rec), errors.New("the owner state holds a record of this join and no admin key of its label, so it is no state that this form wrote. Move it away, or use another state directory (tilism --state DIR)")
	}
	return s.Keys[i], nil
}

// recordedKey is the admin key that rec's own join names; a record whose join is not written yet names the label alone.
func recordedKey(rec join.DeviceJoinRecord) keys.Key {
	key := keys.Key{Label: rec.Label}
	if j, err := agentdoc.DecodeDeviceJoin(rec.Join); err == nil {
		key.Pub, key.Storage = j.Key, j.Kind
	}
	return key
}
