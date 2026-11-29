package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	DeviceWaitJoin     = "join"
	DeviceEndRefused   = "refused"
	DeviceEndCancelled = "cancelled"
	DeviceEndExpired   = "expired"
)

type DeviceArgs struct {
	Label  string
	File   string
	Cancel bool
}

type DeviceInvite struct {
	ID          string
	Expires     time.Time
	Tenant      string
	Version     uint64
	AnchorCheck string
}

// DeviceResult is where a run of `device add` stopped, which cmdtab prints as the document. Exactly 1 of Waiting and End is
// set, and Refusal, the run's 1 line on stderr, is nil for every end but [DeviceEndRefused].
type DeviceResult struct {
	Label   string
	Invite  DeviceInvite
	Waiting string
	End     string
	Refusal error
}

type deviceStep int

const (
	deviceShow deviceStep = iota
	deviceMake
	deviceSend
	deviceCancel
)

// deviceMakerRules is [deviceRules] with the 2 refusals that only a run which makes an invite is held to, because a rerun whose
// device is already published must reach the invite's own end. They come in order: the head's room for the label, and then a
// signer helper that must still answer the head's seal key.
func deviceMakerRules() flowRules {
	rules := deviceRules
	rules.held, rules.helperSealKey = refuseNoRoomForLabel, checkHelperSealKey
	return rules
}

func refuseNoRoomForLabel(head policydoc.Parsed, label string) error {
	if err := head.CheckDeviceRoom(label); err != nil {
		return fmt.Errorf("the policy that this device follows has no room for a device called %s, so nothing was signed: %w", canon.ShellWord(label), err)
	}
	return nil
}

// AddDevice is `tilism device add LABEL --token-out FILE --json` and its `--cancel`. The writes follow in the order that a rerun
// repairs: the record, FILE, and the record's mark that FILE was written. A rerun sends the recorded bytes again with no second
// signature and no second seal.
func (p Publisher) AddDevice(ctx context.Context, args DeviceArgs) (DeviceResult, error) {
	if err := validDeviceLabel(args.Label); err != nil {
		return DeviceResult{}, err
	}
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	run := &deviceRun{p: p, args: args}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return run.begin(ctx, paths, s) }); err != nil {
		return DeviceResult{}, err
	}
	return run.finish(ctx)
}

type deviceRun struct {
	p    Publisher
	args DeviceArgs
	step deviceStep
	rec  join.AddRecord
	sess inviteSession
}

func (r *deviceRun) begin(ctx context.Context, paths localstate.Paths, s *keys.State) (err error) {
	store, err := join.OpenDeviceInvites(paths.Owner)
	if err != nil {
		return err
	}
	rec, found, err := store.ReadAdd(r.args.Label)
	if err != nil {
		return err
	}
	if r.step, err = r.settle(rec, found); err != nil {
		return err
	}
	r.rec = rec
	//nolint:exhaustive // deviceShow prints the record as it is, which needs no session
	switch r.step {
	case deviceMake:
		return r.makeInvite(ctx, paths, s, store)
	case deviceSend, deviceCancel:
		r.sess, err = r.p.deviceSession(ctx, paths, s)
	}
	return err
}

func (r *deviceRun) settle(rec join.AddRecord, found bool) (deviceStep, error) {
	label, file := canon.ShellWord(r.args.Label), canon.ShellWord(r.args.File)
	ours := found && rec.File == r.args.File
	switch {
	case ours && rec.End != "":
		return deviceShow, nil
	case ours && !rec.FileWritten:
		return 0, fmt.Errorf("the invite for %s that this device recorded was never sent, because %s may not have been written, so its token may be lost. Run the command again with a new --token-out path", label, file)
	case ours && r.args.Cancel:
		return deviceCancel, nil
	case ours && !rec.Stood:
		return deviceSend, nil
	case ours:
		return deviceShow, nil
	case r.args.Cancel:
		return 0, fmt.Errorf("this device holds no invite for %s whose token is in %s, so it cancels nothing", label, file)
	case !found:
		return deviceMake, nil
	}
	return r.replace(rec)
}

// replace is [deviceMake] for rec, a record that names another FILE, once its invite is over: it has an end, it was never sent, or
// this device's clock is at its expires plus [waitGrace]. Before then it is a refusal that names the FILE whose run cancels it.
func (r *deviceRun) replace(rec join.AddRecord) (deviceStep, error) {
	if rec.End != "" || !rec.FileWritten {
		return deviceMake, nil
	}
	inv, err := deviceInviteOf(rec)
	if err != nil {
		return 0, err
	}
	if !r.p.Admin.Now().Before(inv.Expires.Add(waitGrace)) {
		return deviceMake, nil
	}
	return 0, fmt.Errorf("this device made an invite for %s whose token is in %s, and it ends at %s. Run this command with --token-out %s and --cancel to cancel it", canon.ShellWord(r.args.Label), canon.ShellWord(rec.File), hhmm(inv.Expires), canon.ShellWord(rec.File))
}

// makeInvite makes a new invite up to the mark that FILE was written. Every refusal comes before the signature, so no unusable
// invite is signed, and the secret of the invite is cleared when the function returns.
func (r *deviceRun) makeInvite(ctx context.Context, paths localstate.Paths, s *keys.State, store *join.DeviceInvites) error {
	a, err := r.p.newApproval(r.args.Label, deviceMakerRules())
	if err != nil {
		return err
	}
	if err := a.open(ctx, paths, s); err != nil {
		return err
	}
	r.sess = a.sess
	if err := r.refuseOpenInvite(ctx); err != nil {
		return err
	}
	if err := refuseExistingFile(r.args.File); err != nil {
		return err
	}
	acct, err := keys.AccountOf(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return fmt.Errorf("a device token can't name this account: %w", err)
	}
	pending, err := join.NewDeviceInvite(rand.Reader, r.p.Admin.Now(), s.Tenant, r.args.Label, a.head)
	if err != nil {
		return err
	}
	defer pending.Forget()
	token, err := pending.DeviceToken(acct)
	if err != nil {
		return err
	}
	defer token.Forget()
	signed, err := r.p.signInvite(ctx, *s, agentdoc.NamespaceDeviceInvite, pending.Document(), "")
	if err != nil {
		return err
	}
	version, hash := token.Anchor()
	rec := join.AddRecord{Label: r.args.Label, File: r.args.File, Invite: signed.GetPayload(), Sig: signed.GetSig(), Seal: pending.Seal(), HeadVersion: version, HeadHash: hash}
	if err := store.WriteAdd(rec); err != nil {
		return err
	}
	if err := join.WriteTokenFile(r.args.File, token); err != nil {
		return err
	}
	rec.FileWritten = true
	if err := store.WriteAdd(rec); err != nil {
		return err
	}
	r.rec, r.step = rec, deviceSend
	return nil
}

// refuseOpenInvite refuses a tenant that lists an open or joined invite of either kind under the label, which a second invite
// would make ambiguous.
func (r *deviceRun) refuseOpenInvite(ctx context.Context) error {
	rows, err := r.sess.openRows(ctx, r.args.Label)
	switch {
	case err != nil:
		return err
	case len(rows) > 0:
		label := canon.ShellWord(r.args.Label)
		return fmt.Errorf("the coordination service lists an open invite for %s, so nothing was signed. Run %s %s to approve it, or %s to cancel it", label, deviceFlowWords.approve, label, deviceFlowWords.cancel(label))
	}
	return nil
}

// refuseExistingFile is the refusal of a FILE that exists, a link included, whether or not it leads anywhere. It is decided before
// the signature, because FILE is created exclusively after it and a refusal then would have spent a touch.
func refuseExistingFile(path string) error {
	switch _, err := os.Lstat(path); {
	case err == nil:
		return fmt.Errorf("%s exists, so nothing was signed. Run the command again with a path where nothing is", canon.ShellWord(path))
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s can't be checked, so nothing was signed: %w", canon.ShellWord(path), err)
	}
	return nil
}

// deviceSession follows no head and asks no helper, because neither is needed to send the recorded bytes or to cancel, and a
// signer that has moved on must not stop the owner from cancelling.
func (p Publisher) deviceSession(ctx context.Context, paths localstate.Paths, s *keys.State) (inviteSession, error) {
	service, err := s.Service()
	if err != nil {
		return inviteSession{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return inviteSession{}, err
	}
	return inviteSession{service: service, tenant: s.Tenant, read: read.Read, call: read.Call}, nil
}

func (r *deviceRun) finish(ctx context.Context) (DeviceResult, error) {
	//nolint:exhaustive // deviceShow prints the record as it is, and makeInvite has set the step of a new invite to deviceSend
	switch r.step {
	case deviceSend:
		return r.send(ctx)
	case deviceCancel:
		return r.cancel(ctx)
	}
	return deviceResultOf(r.rec)
}

// post sends the recorded invite and its seal to the service. It returns a refusal of the service as it is, wrapping
// [errInviteRefused], and records nothing.
func (r *deviceRun) post(ctx context.Context) error {
	inv, err := deviceInviteOf(r.rec)
	if err != nil {
		return err
	}
	signed := &commonv1.Signed{Payload: r.rec.Invite, Sig: r.rec.Sig}
	_, err = r.sess.createInvite(ctx, signed, r.rec.Seal, inv.ID, "The invite is kept in this device's record, and the same command sends it again", deviceFlowWords)
	return err
}

// send posts the invite and marks that it stood. A refusal by the service is the end [DeviceEndRefused], recorded because no
// invite exists to cancel, and any other failure is returned with the record as it is, which the rerun sends again.
func (r *deviceRun) send(ctx context.Context) (DeviceResult, error) {
	err := r.post(ctx)
	switch {
	case errors.Is(err, errInviteRefused):
		res, markErr := r.mark(func(rec *join.AddRecord) { rec.End = DeviceEndRefused })
		res.Refusal = err
		return res, markErr
	case err != nil:
		return DeviceResult{}, err
	}
	return r.mark(func(rec *join.AddRecord) { rec.Stood = true })
}

// cancel is `--cancel`. An invite never confirmed as sent is sent first, because the service answers the same bytes as a
// duplicate, while a not_found proves nothing: a request still in flight could store the invite after that answer. A refusal
// of that send records no end, for the same reason.
func (r *deviceRun) cancel(ctx context.Context) (DeviceResult, error) {
	if !r.rec.Stood {
		err := r.post(ctx)
		switch {
		case errors.Is(err, errInviteRefused):
			label := canon.ShellWord(r.args.Label)
			return DeviceResult{}, fmt.Errorf("the invite for %s was not cancelled, and nothing was recorded, because the service refused to take it first: %w. Run --cancel again, or run %s %s with the same FILE and no --cancel, which records the refusal so that a new FILE makes a new invite at once", label, err, deviceFlowWords.add, label)
		case err != nil:
			return DeviceResult{}, err
		}
		if _, err := r.mark(func(rec *join.AddRecord) { rec.Stood = true }); err != nil {
			return DeviceResult{}, err
		}
	}
	inv, err := deviceInviteOf(r.rec)
	if err != nil {
		return DeviceResult{}, err
	}
	state, err := r.sess.cancel(ctx, inv.ID, ownerv1.CancelReason_CANCEL_REASON_OWNER)
	if err != nil {
		return DeviceResult{}, fmt.Errorf("the invite for %s could not be cancelled: %w", canon.ShellWord(r.args.Label), err)
	}
	var end string
	//nolint:exhaustive // only an ended invite is recorded, and the default arm refuses every other state
	switch state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		end = DeviceEndCancelled
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		end = DeviceEndExpired
	default:
		return DeviceResult{}, fmt.Errorf("the coordination service says that the invite for %s is %s, so it is not cancelled and nothing was recorded", canon.ShellWord(r.args.Label), state)
	}
	return r.mark(func(rec *join.AddRecord) { rec.End = end })
}

func (r *deviceRun) mark(change func(*join.AddRecord)) (DeviceResult, error) {
	rec, err := r.p.markAdd(r.rec, change)
	if err != nil {
		return DeviceResult{}, err
	}
	return deviceResultOf(rec)
}

// markAdd applies change under the owner lock to the record as the store holds it now, so that a run that sent with no lock
// never writes over what another run recorded meanwhile. The record must still be held's invite, because a FILE can be reused
// for a later invite.
func (p Publisher) markAdd(held join.AddRecord, change func(*join.AddRecord)) (join.AddRecord, error) {
	var out join.AddRecord
	err := p.Admin.LockedState(func(paths localstate.Paths, _ *keys.State) error {
		store, err := join.OpenDeviceInvites(paths.Owner)
		if err != nil {
			return err
		}
		rec, found, err := store.ReadAdd(held.Label)
		switch {
		case err != nil:
			return err
		case !found || rec.File != held.File || !bytes.Equal(rec.Invite, held.Invite):
			return errors.New("the record of the invite changed while this run called the service, so nothing more was recorded. Run the command again")
		}
		change(&rec)
		out = rec
		return store.WriteAdd(rec)
	})
	return out, err
}

// deviceInviteOf reads the invite's document from rec, so that the document of a run that made the invite and of a rerun are the
// same bytes.
func deviceInviteOf(rec join.AddRecord) (DeviceInvite, error) {
	inv, err := agentdoc.DecodeDeviceInvite(rec.Invite)
	if err != nil {
		return DeviceInvite{}, fmt.Errorf("the record of the invite for %s holds no invite that a reader accepts: %w", canon.ShellWord(rec.Label), err)
	}
	check, err := agentdoc.AnchorCheck(sha256.Sum256(rec.Invite), rec.HeadHash)
	if err != nil {
		return DeviceInvite{}, fmt.Errorf("the record of the invite for %s holds no head to anchor it to: %w", canon.ShellWord(rec.Label), err)
	}
	return DeviceInvite{
		ID: inv.InviteID, Expires: time.Unix(int64(inv.Expires), 0), Tenant: inv.Tenant, Version: rec.HeadVersion, AnchorCheck: check, //nolint:gosec // G115: DecodeDeviceInvite holds expires to 2^53-1
	}, nil
}

func deviceResultOf(rec join.AddRecord) (DeviceResult, error) {
	inv, err := deviceInviteOf(rec)
	if err != nil {
		return DeviceResult{}, err
	}
	res := DeviceResult{Label: rec.Label, Invite: inv, End: rec.End}
	if rec.End == "" {
		res.Waiting = DeviceWaitJoin
	}
	return res, nil
}

// ErrOtherChangeWaits is a device's publish that found another change kept on this device. The run publishes nothing
// until the owner has cancelled that change.
var ErrOtherChangeWaits = errors.New("another change is kept on this device, so the device was not published")

// DevicePublished is the head that holds the device's 2 keys after [Approval.PublishDevice]: the one that the coordination
// service took from this run's send, or the one that an earlier run's kept pair made.
type DevicePublished struct {
	Head keys.Head
}

// PublishDevice publishes the device that the owner's code approved: the verified head with the device's admin key and read
// key added as 1 unit, and nothing else. It refuses a [join.Matched] of another invite or of an agent invite, and a head that
// moved since the code is [ErrHeadMoved].
func (r *Approval) PublishDevice(ctx context.Context, m join.Matched) (DevicePublished, error) {
	if m.Flow() != agentdoc.FlowDeviceInvite || m.InviteID() != r.id {
		return DevicePublished{}, errNotThisMatch
	}
	if err := checkLife(r.p.Life); err != nil {
		return DevicePublished{}, err
	}
	d, p := deviceOf(m), r.p
	p.onlyHead = r.head.Hash()
	var published DevicePublished
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		published, err = p.publishDevice(ctx, paths, s, d)
		return err
	})
	return published, err
}

// deviceOf is the keys that m's join gave its device, which are the 1 source of the keys that a device's publish carries.
func deviceOf(m join.Matched) policy.Device {
	return policy.Device{
		Admin: policydoc.AdminKey{Key: keyLine(m.Key()), Label: m.Label(), Kind: m.Kind()},
		Read:  policydoc.ReadKey{Key: m.ReadKey(), Device: m.Label(), SealKey: m.SealKey()},
	}
}

func deviceWords(d policy.Device) (string, error) {
	admin, err := names.KeyLine(d.Admin.Key)
	if err != nil {
		return "", fmt.Errorf("the device's admin key: %w", err)
	}
	read, err := names.KeyLine(d.Read.Key)
	if err != nil {
		return "", fmt.Errorf("the device's read key: %w", err)
	}
	return fmt.Sprintf("Adds the device %s, admin key %s, read key %s", d.Admin.Label, ssh.FingerprintSHA256(admin), ssh.FingerprintSHA256(read)), nil
}

func (p Publisher) publishDevice(ctx context.Context, paths localstate.Paths, s *keys.State, d policy.Device) (DevicePublished, error) {
	service, err := s.Service()
	if err != nil {
		return DevicePublished{}, err
	}
	if later, err := laterState(*s); err != nil || !later {
		return DevicePublished{}, errors.Join(errNoPolicyForDevice, err)
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	if adopted && err == nil && !holdsDevice(pl.head.Doc(), d) {
		// adopt removed the file of a kept change that is not the device's, so this plan can't adopt again.
		pl, _, err = p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	}
	switch {
	case errors.Is(err, ErrHeadMoved):
		// laterPlan's own wrap speaks of policy.yaml and host add, which a device's owner never ran.
		return DevicePublished{}, fmt.Errorf("%w: the code was bound to an earlier policy. Run device add again, which makes a new code", ErrHeadMoved)
	case err != nil:
		return DevicePublished{}, err
	case holdsDevice(pl.head.Doc(), d):
		return DevicePublished{Head: *s.Head}, nil
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	if err := keptDevicePair(ctx, file, pl.head.Doc(), d); err != nil {
		return DevicePublished{}, err
	}
	pub, err := p.pair(ctx, paths, file, *s, pl)
	if err != nil {
		return DevicePublished{}, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return DevicePublished{}, err
	}
	return DevicePublished{Head: *s.Head}, nil
}

func holdsDevice(head policydoc.Doc, d policy.Device) bool {
	return listHolds(head.AdminKeys, d.Admin) && listHolds(head.ReadKeys, d.Read)
}

func listHolds[T comparable](l policydoc.List[T], x T) bool {
	for _, v := range l.All() {
		if v == x {
			return true
		}
	}
	return false
}

var errNoPolicyForDevice = errors.New("this device has no published policy to add a device to")

// keptDevicePair is nil when no change is kept, or when the kept change is the head with the device d and nothing else. Any
// other change is [ErrOtherChangeWaits], whoever signed it. It decides by the policy that the change holds, not by labels,
// so that a change that gives the label to another key is another change.
func keptDevicePair(ctx context.Context, file string, head policydoc.Doc, d policy.Device) error {
	kept, err := changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	doc, err := kept.Doc()
	if err != nil {
		return err
	}
	switch only, err := policy.Unchanged(d.AddedTo(head), doc); {
	case err != nil:
		return err
	case !only:
		return fmt.Errorf("%w: change %s waits and is not the publish of the device %s over the current head. Run tilism change cancel %[2]s to drop it", ErrOtherChangeWaits, kept.ID(), d.Admin.Label)
	}
	return nil
}
