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
	"slices"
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
	DeviceWaitJoin      = "join"
	DeviceWaitHeadMoved = "head-moved"
	DeviceWaitCode      = "code"
	DeviceWaitFollow    = "follow"

	DeviceEndJoined           = "joined"
	DeviceEndMismatch         = "mismatch"
	DeviceEndRefused          = "refused"
	DeviceEndCancelled        = "cancelled"
	DeviceEndExpired          = "expired"
	DeviceEndApproveElsewhere = "approve-elsewhere"

	DeviceCodeTypo    = "typo"
	DeviceCodeDiffers = "differs"
)

// DeviceArgs is what `device add` is asked, with at most 1 of the owner's answers: the yes to the warning that the head moved,
// the code that the owner typed, or the cancel of the invite.
type DeviceArgs struct {
	Label     string
	File      string
	Wait      time.Duration
	Continue  bool
	CodeStdin bool
	CodeFile  string
	Cancel    bool
}

func (a DeviceArgs) hasCode() bool { return a.CodeStdin || a.CodeFile != "" }

type DeviceInvite struct {
	ID          string
	Expires     time.Time
	Tenant      string
	Version     uint64
	AnchorCheck string
}

// DeviceResult is where a run of `device add` stopped, which cmdtab prints as the document. Exactly 1 of Waiting and End is set,
// and Refusal is the run's 1 line on stderr that goes with the document, or nil.
type DeviceResult struct {
	Label      string
	Invite     DeviceInvite
	Approver   string
	CodeResult string
	TriesLeft  int
	Waiting    string
	Retry      string
	End        string
	Refusal    error
}

type deviceStep int

const (
	deviceShow deviceStep = iota
	deviceMake
	deviceSend
	deviceCancel
	deviceResume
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
	run := &deviceRun{p: p, args: args, deadline: p.Admin.Now().Add(args.Wait)}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return run.begin(ctx, paths, s) }); err != nil {
		return DeviceResult{}, err
	}
	return run.finish(ctx)
}

type deviceRun struct {
	p        Publisher
	args     DeviceArgs
	deadline time.Time
	step     deviceStep
	rec      join.AddRecord
	sess     inviteSession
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
	//nolint:exhaustive // deviceShow prints the record as it is, and deviceResume follows the head through its own approval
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
		return deviceResume, nil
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
	case deviceResume:
		return r.resume(ctx)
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
		res, markErr := r.mark(ctx, func(rec *join.AddRecord) { rec.End = DeviceEndRefused })
		res.Refusal = err
		return res, markErr
	case err != nil:
		return DeviceResult{}, err
	}
	return r.mark(ctx, func(rec *join.AddRecord) { rec.Stood = true })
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
		if _, err := r.mark(ctx, func(rec *join.AddRecord) { rec.Stood = true }); err != nil {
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
	//nolint:exhaustive // only an ended invite is recorded, an approved one is step 13's, and the default arm refuses the rest
	switch state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		end = DeviceEndCancelled
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		end = DeviceEndExpired
	case ownerv1.InviteState_INVITE_STATE_APPROVED:
		return r.joined(ctx)
	default:
		return DeviceResult{}, fmt.Errorf("the coordination service says that the invite for %s is %s, so it is not cancelled and nothing was recorded", canon.ShellWord(r.args.Label), state)
	}
	return r.mark(ctx, func(rec *join.AddRecord) { rec.End = end })
}

func (r *deviceRun) mark(ctx context.Context, change func(*join.AddRecord)) (DeviceResult, error) {
	rec, err := r.p.markAdd(ctx, r.rec, change)
	if err != nil {
		return DeviceResult{}, err
	}
	r.rec = rec
	return deviceResultOf(rec)
}

func (r *deviceRun) end(ctx context.Context, word string, cause error) (DeviceResult, error) {
	res, err := r.mark(ctx, func(rec *join.AddRecord) { rec.End = word })
	res.Refusal = cause
	return res, err
}

func (r *deviceRun) at(waiting string) (DeviceResult, error) {
	res, err := deviceResultOf(r.rec)
	res.Waiting = waiting
	return res, err
}

// A publish that an earlier run signed and did not send is not read here, because the code that it was signed for is not
// recorded: the run takes the code again, and [Approval.PublishDevice] sends that publish with no new signature.
func (r *deviceRun) resume(ctx context.Context) (DeviceResult, error) {
	a, err := r.approval(ctx)
	if err != nil {
		return DeviceResult{}, err
	}
	if holdsJoin(a.head.Doc(), r.rec) {
		return r.end(ctx, DeviceEndJoined, nil)
	}
	stored, err := a.WaitJoined(ctx, r.deadline)
	switch {
	case errors.Is(err, ErrStillWaiting):
		return r.at(DeviceWaitJoin)
	case errors.Is(err, ErrInviteApproved):
		return r.joined(ctx)
	case errors.Is(err, ErrInviteCancelled):
		return r.end(ctx, DeviceEndCancelled, nil)
	case errors.Is(err, join.ErrExpired):
		return r.end(ctx, DeviceEndExpired, nil)
	case err != nil:
		return DeviceResult{}, err
	}
	return r.approve(ctx, a, stored)
}

func (r *deviceRun) approval(ctx context.Context) (*Approval, error) {
	inv, err := deviceInviteOf(r.rec)
	if err != nil {
		return nil, err
	}
	return r.p.DeviceApproval(ctx, r.args.Label, join.Want{InviteID: inv.ID, Doc: r.rec.Invite}, inv.Expires)
}

// approve runs [Approval.Admit], [Approval.Open], [Approval.Reveal] and [Approval.Check] in order on every run, a rerun included,
// because each holds the checks of its step.
func (r *deviceRun) approve(ctx context.Context, a *Approval, stored *ownerv1.StoredInvite) (DeviceResult, error) {
	joined, err := a.Admit(ctx, stored)
	if err != nil {
		return r.refused(ctx, a, err)
	}
	if err := r.recordJoin(ctx, joined); err != nil {
		return DeviceResult{}, err
	}
	opened, err := a.Open(ctx, stored, joined)
	if err != nil {
		return r.refused(ctx, a, err)
	}
	if a.HeadMoved(opened) && !r.args.Continue && !revealedBy(stored, opened.joined, opened.device) {
		opened.Forget()
		return r.at(DeviceWaitHeadMoved)
	}
	pins, device := opened.pins, opened.device
	expected, err := a.Reveal(ctx, opened)
	defer expected.Forget()
	var elsewhere *OtherDeviceFirstError
	switch {
	case errors.As(err, &elsewhere):
		return r.mark(ctx, func(rec *join.AddRecord) { rec.Approver, rec.End = elsewhere.Device, DeviceEndApproveElsewhere })
	case err != nil:
		return r.refused(ctx, a, err)
	}
	if r.rec.Approver != device {
		if _, err := r.mark(ctx, func(rec *join.AddRecord) { rec.Approver = device }); err != nil {
			return DeviceResult{}, err
		}
	}
	if !r.args.hasCode() {
		left, err := triesLeft(pins, a.id)
		if err != nil {
			return DeviceResult{}, err
		}
		return r.waitsForCode("", left)
	}
	return r.takeCode(ctx, a, expected, pins)
}

func (r *deviceRun) recordJoin(ctx context.Context, joined *join.Joined) error {
	device, err := agentdoc.DecodeDeviceJoin(joined.Document())
	switch {
	case err != nil:
		return err
	case r.rec.JoinKey == device.Key && r.rec.JoinReadKey == device.ReadKey:
		return nil
	}
	_, err = r.mark(ctx, func(rec *join.AddRecord) { rec.JoinKey, rec.JoinReadKey = device.Key, device.ReadKey })
	return err
}

func (r *deviceRun) takeCode(ctx context.Context, a *Approval, expected *join.Expected, pins *join.Pins) (DeviceResult, error) {
	if !r.p.Admin.Now().Before(a.expires) {
		return r.end(ctx, DeviceEndExpired, nil)
	}
	typed, err := r.typedCode()
	if err != nil {
		return DeviceResult{}, err
	}
	defer clear(typed)
	m, err := a.Check(ctx, expected, typed)
	var miss *MismatchError
	switch {
	case errors.Is(err, agentdoc.ErrTypo):
		left, err := triesLeft(pins, a.id)
		if err != nil {
			return DeviceResult{}, err
		}
		return r.waitsForCode(DeviceCodeTypo, left)
	case errors.As(err, &miss):
		return r.waitsForCode(DeviceCodeDiffers, miss.TriesLeft)
	case errors.Is(err, join.ErrExpired):
		return r.end(ctx, DeviceEndExpired, nil)
	case err != nil:
		return r.refused(ctx, a, err)
	}
	return r.publish(ctx, a, m)
}

// typedCode reads the line that the owner typed, from stdin or from PATH, which [localstate.OpenPrivateFile] opens and
// refuses unless it is a private regular file of this user's. No error repeats a byte of what was read.
func (r *deviceRun) typedCode() ([]byte, error) {
	if r.args.CodeStdin {
		return join.ReadCodeInput(r.p.Admin.In)
	}
	f, err := localstate.OpenPrivateFile(r.args.CodeFile)
	if err != nil {
		return nil, fmt.Errorf("the code that was typed can't be read, so nothing was approved: %w", err)
	}
	defer func() { _ = f.Close() }()
	return join.ReadCodeInput(f)
}

func (r *deviceRun) waitsForCode(found string, left int) (DeviceResult, error) {
	res, err := r.at(DeviceWaitCode)
	res.CodeResult, res.TriesLeft = found, left
	return res, err
}

// triesLeft is the codes that this device still takes for the invite id, counted in the pin store that every run and both
// forms share.
func triesLeft(pins *join.Pins, id string) (int, error) {
	misses, err := pins.Misses(id)
	return join.MaxMisses - misses, err
}

// publish is step 12 and then step 13 with no wait for the service to show the invite approved, because a cancel or the clock
// in that wait would end as nothing added a run whose device is in the head. It holds the owner lock once for the publish and
// the run's record, so no end comes between the publish and `joined`.
func (r *deviceRun) publish(ctx context.Context, a *Approval, m join.Matched) (DeviceResult, error) {
	_, err := a.publishDeviceFor(ctx, m, r)
	switch {
	case err == nil, errors.Is(err, errDeviceEnded):
		return deviceResultOf(r.rec)
	case r.rec.End == DeviceEndJoined:
		res, resErr := deviceResultOf(r.rec)
		res.Refusal = err
		return res, resErr
	}
	return DeviceResult{}, err
}

var errDeviceEnded = errors.New("the invite has an end that another run recorded, so the device was not published")

// admit refuses the publish with [errDeviceEnded] once the run's record, as the store holds it now, has an end. A --cancel
// between this run's check and its publish has recorded its end by then, and a publish after it would add a device that the
// end told the owner was not added.
func (r *deviceRun) admit(owner string) error {
	_, rec, err := heldAdd(owner, r.rec)
	switch {
	case err != nil:
		return err
	case rec.End != "":
		r.rec = rec
		return errDeviceEnded
	}
	return nil
}

// kept adds id, the change kept for the device, to the run's record as the store holds it now, so that every end but
// [DeviceEndJoined] drops it by that ID ([dropKeptDevice]).
func (r *deviceRun) kept(owner, id string) error {
	store, rec, err := heldAdd(owner, r.rec)
	if err != nil {
		return err
	}
	if rec.KeptChange != id {
		rec.KeptChange = id
		if err := store.WriteAdd(rec); err != nil {
			return err
		}
	}
	r.rec = rec
	return nil
}

func (r *deviceRun) published(ctx context.Context, owner string) error {
	rec, err := markHeld(ctx, owner, r.rec, func(rec *join.AddRecord) { rec.End = DeviceEndJoined })
	if err != nil {
		return err
	}
	r.rec = rec
	return nil
}

// joined is step 13 for an invite that the service shows approved: the head that this device follows now must hold the join
// that step 7 recorded. A head that lacks it is refused, because the service's word is not the head's.
func (r *deviceRun) joined(ctx context.Context) (DeviceResult, error) {
	a, err := r.approval(ctx)
	if err != nil {
		word, retry := followRetry(err)
		if !retry {
			return DeviceResult{}, err
		}
		if err := pause(ctx, r.deadline.Sub(r.p.Admin.Now())); err != nil {
			return DeviceResult{}, err
		}
		res, resErr := r.at(DeviceWaitFollow)
		res.Retry, res.Refusal = word, err
		return res, resErr
	}
	if !holdsJoin(a.head.Doc(), r.rec) {
		return DeviceResult{}, fmt.Errorf("the coordination service shows the invite for %s approved, and the policy that this device follows holds no such device. Run tilism status to check", canon.ShellWord(r.args.Label))
	}
	return r.end(ctx, DeviceEndJoined, nil)
}

// refused records the end of a refusal that cancels the invite only once the cancel took, so a failed cancel is an error with no
// end and the rerun cancels again. A cancel answered with [ErrInviteApproved] cancelled nothing, so the end is step 13's, which
// records an end only from the head.
func (r *deviceRun) refused(ctx context.Context, a *Approval, err error) (DeviceResult, error) {
	switch {
	case !a.cancelOnClose && !a.ended && errors.Is(err, join.ErrExpired):
		return r.end(ctx, DeviceEndExpired, nil)
	case !a.cancelOnClose && !a.ended:
		return DeviceResult{}, err
	}
	closeErr := a.Close()
	switch {
	case errors.Is(err, ErrInviteApproved), errors.Is(closeErr, ErrInviteApproved):
		res, joinErr := r.joined(ctx)
		if joinErr != nil {
			return res, oneLine(err, joinErr)
		}
		res.Refusal = oneLine(err, res.Refusal)
		return res, nil
	case closeErr != nil:
		return DeviceResult{}, oneLine(err, closeErr)
	case errors.Is(err, join.ErrMismatch):
		return r.end(ctx, DeviceEndMismatch, nil)
	}
	return r.end(ctx, DeviceEndRefused, err)
}

// oneLine is err and then more in 1 sentence, or whichever is not nil, because a run prints its reason as 1 `tilism:` line and
// [errors.Join] puts a newline between its errors. errors.Is and errors.As find both.
func oneLine(err, more error) error {
	switch {
	case more == nil:
		return err
	case err == nil:
		return more
	}
	return fmt.Errorf("%w, and %w", err, more)
}

// holdsJoin is whether head holds the join that rec recorded: its key as an admin key with rec's label, and its read key as
// that device's read key, whoever published them.
func holdsJoin(head policydoc.Doc, rec join.AddRecord) bool {
	return rec.JoinKey != "" &&
		listAny(head.AdminKeys, func(k policydoc.AdminKey) bool { return k.Key == rec.JoinKey && k.Label == rec.Label }) &&
		listAny(head.ReadKeys, func(k policydoc.ReadKey) bool { return k.Key == rec.JoinReadKey && k.Device == rec.Label })
}

func listAny[T any](l policydoc.List[T], match func(T) bool) bool {
	for _, v := range l.All() {
		if match(v) {
			return true
		}
	}
	return false
}

// revealedBy is whether the invite as stored holds a reveal of device that meets device's commit. The service can list any reveal
// under any name, so only one that device made counts as the owner's earlier yes.
func revealedBy(stored *ownerv1.StoredInvite, joined *join.Joined, device string) bool {
	return slices.ContainsFunc(stored.GetReveals(), func(r *ownerv1.InviteReveal) bool {
		return r.GetDevice() == device && joined.Invite().CheckReveal(device, r.GetReveal()) == nil
	})
}

func (p Publisher) markAdd(ctx context.Context, held join.AddRecord, change func(*join.AddRecord)) (join.AddRecord, error) {
	var out join.AddRecord
	err := p.Admin.LockedState(func(paths localstate.Paths, _ *keys.State) error {
		var err error
		out, err = markHeld(ctx, paths.Owner, held, change)
		return err
	})
	return out, err
}

// markHeld applies change to the add record for held.Label as the store holds it now, for a caller that holds the owner
// lock, so a run never writes over another run's record. A record that has an end keeps it, because the app may have acted
// on it. Every end but [DeviceEndJoined] first drops the kept change ([dropKeptDevice]), and a failed drop records nothing.
func markHeld(ctx context.Context, owner string, held join.AddRecord, change func(*join.AddRecord)) (join.AddRecord, error) {
	store, rec, err := heldAdd(owner, held)
	if err != nil {
		return join.AddRecord{}, err
	}
	if rec.End != "" {
		return rec, nil
	}
	change(&rec)
	if rec.End != "" && rec.End != DeviceEndJoined {
		if err := dropKeptDevice(ctx, owner, rec.KeptChange); err != nil {
			return join.AddRecord{}, fmt.Errorf("the publish of %s that this device kept could not be dropped, so the end %s was not recorded. Run the command again: %w", canon.ShellWord(rec.Label), rec.End, err)
		}
	}
	return rec, store.WriteAdd(rec)
}

// heldAdd is the add record for held.Label as the store under owner holds it now, for a caller that holds the owner lock. The
// record must still be held's invite, because a FILE can be reused for a later invite.
func heldAdd(owner string, held join.AddRecord) (*join.DeviceInvites, join.AddRecord, error) {
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return nil, join.AddRecord{}, err
	}
	rec, found, err := store.ReadAdd(held.Label)
	switch {
	case err != nil:
		return nil, join.AddRecord{}, err
	case !found || rec.File != held.File || !bytes.Equal(rec.Invite, held.Invite):
		return nil, join.AddRecord{}, errors.New("the record of the invite changed while this run called the service, so nothing more was recorded. Run the command again")
	}
	return store, rec, nil
}

// dropKeptDevice cancels the change id that step 12 kept for the device under owner, so that an end which says nothing was
// added leaves no change that a later `tilism publish` sends. It drops that ID and no other, because another kept change that
// holds the device may be another device's publish or a later change of the owner's.
func dropKeptDevice(ctx context.Context, owner, id string) error {
	if id == "" {
		return nil
	}
	digits, err := changes.ParseID(id)
	if err != nil {
		return err
	}
	_, err = changes.Cancel(ctx, filepath.Join(owner, localstate.PendingPublishFile), digits)
	if errors.Is(err, changes.ErrNoChange) || errors.Is(err, changes.ErrOtherChange) {
		return nil
	}
	return err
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

// deviceResultOf is the result of a run that stops at rec. The end [DeviceEndMismatch] is the 3rd code that differed, so its
// document says so whichever run prints it.
func deviceResultOf(rec join.AddRecord) (DeviceResult, error) {
	inv, err := deviceInviteOf(rec)
	if err != nil {
		return DeviceResult{}, err
	}
	res := DeviceResult{Label: rec.Label, Invite: inv, Approver: rec.Approver, End: rec.End}
	switch rec.End {
	case "":
		res.Waiting = DeviceWaitJoin
	case DeviceEndMismatch:
		res.CodeResult = DeviceCodeDiffers
	}
	return res, nil
}

// ErrOtherChangeWaits is a device's publish that found another change kept on this device. The run publishes nothing until the
// owner has cancelled that change.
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
	return r.publishDeviceFor(ctx, m, unrecorded{})
}

// publishRecord is the add record of a device's publish, read and written under the owner lock held for the publish, so that
// no other run's end comes between the read, the publish and its end.
type publishRecord interface {
	// admit is called before the publish is kept, signed or sent, and its error stops the publish.
	admit(owner string) error
	// kept records id, the change that this device keeps for the device, before that change is kept or sent.
	kept(owner, id string) error
	// published is called once the head holds the device, before the lock is released.
	published(ctx context.Context, owner string) error
}

type unrecorded struct{}

func (unrecorded) admit(string) error                      { return nil }
func (unrecorded) kept(string, string) error               { return nil }
func (unrecorded) published(context.Context, string) error { return nil }

func (r *Approval) publishDeviceFor(ctx context.Context, m join.Matched, rec publishRecord) (DevicePublished, error) {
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
		published, err = p.publishDevice(ctx, paths, s, d, rec)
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

// publishDevice is [Approval.PublishDevice] with the owner lock held. rec admits the publish before anything is kept or
// signed, records the change's ID before that change is kept ([recordingKept]), and records the end once the head holds the
// device, all under the 1 hold of the lock. A record that can't be written stops the publish before the next step.
func (p Publisher) publishDevice(ctx context.Context, paths localstate.Paths, s *keys.State, d policy.Device, rec publishRecord) (DevicePublished, error) {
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
		return devicePublished(ctx, paths.Owner, s, rec)
	}
	if err := rec.admit(paths.Owner); err != nil {
		return DevicePublished{}, err
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	id, err := keptDevicePair(ctx, file, pl.head.Doc(), d)
	if err != nil {
		return DevicePublished{}, err
	}
	if pl, err = recordingKept(paths.Owner, id, rec, pl); err != nil {
		return DevicePublished{}, err
	}
	pub, err := p.pair(ctx, paths, file, *s, pl)
	if err != nil {
		return DevicePublished{}, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return DevicePublished{}, sendFailed(ctx, paths.Owner, s, pub, d, rec, err)
	}
	return devicePublished(ctx, paths.Owner, s, rec)
}

// sendFailed records rec's end when the service took the policy before a grants upload or its save failed, because that head
// holds d. Otherwise a later end, such as a --cancel that a hostile service answers CANCELLED, would tell the owner that a
// device the head holds was not added.
func sendFailed(ctx context.Context, owner string, s *keys.State, pub publication, d policy.Device, rec publishRecord, err error) error {
	if !landedDevice(s, pub, d) {
		return err
	}
	return oneLine(err, rec.published(ctx, owner))
}

func landedDevice(s *keys.State, pub publication, d policy.Device) bool {
	object := pub.pair.GetPolicy().GetObject()
	if s.Head == nil || s.Head.Hash != policydoc.Hash(object) {
		return false
	}
	draft, err := policydoc.ParseDraft(object)
	return err == nil && holdsDevice(draft.DraftDoc(), d)
}

// recordingKept is pl with rec recording the ID of the change for the device before anything is kept. An ID is the hash of
// the policy alone ([changes.ID]), so it is known before [Publisher.newChange] keeps the change, and a stop between the 2
// writes leaves an ID that drops nothing.
func recordingKept(owner, id string, rec publishRecord, pl plan) (plan, error) {
	if id != "" {
		return pl, rec.kept(owner, id)
	}
	compile := pl.compile
	pl.compile = func() (compiled, error) {
		c, err := compile()
		if err != nil {
			return c, err
		}
		return c, rec.kept(owner, changes.ID(c.policy))
	}
	return pl, nil
}

// devicePublished is the result of a publish whose head s holds the device, with rec's end recorded while the lock is held.
func devicePublished(ctx context.Context, owner string, s *keys.State, rec publishRecord) (DevicePublished, error) {
	if err := rec.published(ctx, owner); err != nil {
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

// keptDevicePair is the ID of the change that file keeps when it is the head with the device d and nothing else, "" when
// none is kept, and [ErrOtherChangeWaits] for any other change. It decides by the policy ([policy.Unchanged]) and not by
// labels, so that a change that gives the label to another key is another change.
func keptDevicePair(ctx context.Context, file string, head policydoc.Doc, d policy.Device) (string, error) {
	kept, err := changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	}
	doc, err := kept.Doc()
	if err != nil {
		return "", err
	}
	switch only, err := devicePublishOf(head, doc, d); {
	case err != nil:
		return "", err
	case !only:
		return "", fmt.Errorf("%w: change %s waits and is not the publish of the device %s over the current head. Run tilism change cancel %[2]s to drop it", ErrOtherChangeWaits, kept.ID(), d.Admin.Label)
	}
	return kept.ID(), nil
}

// devicePublishOf is whether doc, the policy of a kept change, is head with the device d and nothing else. It decides by the
// policy ([policy.Unchanged]), and not by labels, so that a change that gives the label to another key is another change.
func devicePublishOf(head, doc policydoc.Doc, d policy.Device) (bool, error) {
	return policy.Unchanged(d.AddedTo(head), doc)
}
