package publish

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

var (
	// ErrDeviceRefused is a join whose keys the head that verified it does not take. It wraps the policy's own refusal, and
	// [Approval.Close] cancels the invite, because the invite takes 1 join.
	ErrDeviceRefused = errors.New("the device's join does not fit the policy that this device follows, so nothing was revealed or asked and the invite is cancelled")

	// ErrHelperQuorum is a device whose admin key a signer helper holds, at an admin threshold above 1. A helper signs only a
	// publish that 1 admin key may sign, so the reveal that leads to the device's publish is not sent.
	ErrHelperQuorum = errors.New("a signer helper signs only a publish that 1 admin key may sign, and your policy needs more, so this device can't approve a device invite until a helper can co-sign a publish that needs more. An owner device whose admin key Tilism Access holds can approve it")
)

// deviceRules has no files that hold a label, because a device's keys enter the policy only through the publish of the verified
// head. The head's room for the label is [checkDeviceJoin]'s at step 7, and the helper is asked before each `open-seal`.
var deviceRules = flowRules{valid: validDeviceLabel, fits: checkDeviceJoin, beforeReveal: refuseHelperQuorum, expect: expectDevice, words: deviceFlowWords}

var deviceFlowWords = flowWords{
	party:    "new device",
	add:      "tlmaccess device add",
	approve:  "tlmaccess device approve",
	revoke:   "tlmaccess key revoke",
	noPolicy: "an invite names a device that your policy will hold",
	cancel:   func(label string) string { return "tlmaccess device approve " + label + " --json --cancel" },
	cancelOne: func(label string) string {
		return "tlmaccess device approve " + label + " --json --cancel, then run tlmaccess device add " + label + " again"
	},
	cancelEach: func(label string) string {
		return "tlmaccess device approve " + label + " --json --invite-id ID --cancel for each open invite, then run tlmaccess device add " + label + " again"
	},
}

// DeviceApproval is the approval of the device invite whose ID is want.InviteID, for the device that the owner calls label.
// Before anything is read of the invite, it refuses only a label that is no account name ([UsageError]), a device with no
// published policy, and a head that can't be followed. expires bounds only the wait for the join.
func (p Publisher) DeviceApproval(ctx context.Context, label string, want join.Want, expires time.Time) (*Approval, error) {
	a, err := p.newApproval(label, deviceRules)
	if err != nil {
		return nil, err
	}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	a.approves(want, expires)
	return a, nil
}

// followDevice follows the head with the refusals of a run that makes no invite. The caller must hold the owner lock over
// paths and s.
func (p Publisher) followDevice(ctx context.Context, paths localstate.Paths, s *keys.State, label string) (*Approval, error) {
	a, err := p.newApproval(label, deviceRules)
	if err != nil {
		return nil, err
	}
	if err := a.open(ctx, paths, s); err != nil {
		return nil, err
	}
	return a, nil
}

// approves makes a the approval of the invite that want names, ending at expires, held to [agentdoc.MaxInviteLife] from now.
func (a *Approval) approves(want join.Want, expires time.Time) {
	a.id, a.want = want.InviteID, want
	a.want.Tenant, a.want.Label = a.sess.tenant, a.name
	a.expires = earliest(expires, a.p.Admin.Now().Add(agentdoc.MaxInviteLife*time.Second))
}

// validDeviceLabel refuses a label outside the account name grammar as a [UsageError].
func validDeviceLabel(label string) error {
	if !names.ValidAccount(label) {
		return &UsageError{fmt.Errorf("%s is not a device label", canon.Quote([]byte(label)))}
	}
	return nil
}

// checkDeviceJoin checks the keys of the verified join against this run's head, including the head's room for the join's
// label. So a label that another device took after the invite was made is a refused join, and no refusal before the invite.
func checkDeviceJoin(head policydoc.Parsed, joined *join.Joined) error {
	device, err := agentdoc.DecodeDeviceJoin(joined.Document())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceRefused, err)
	}
	if err := head.CheckDevice(joined.Label(), device.Key, device.ReadKey, device.SealKey); err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceRefused, err)
	}
	return nil
}

func checkJoinRequest(head policydoc.Parsed, req agentdoc.JoinRequest) error {
	if err := head.CheckDevice(req.Label, req.Key, req.ReadKey, req.SealKey); err != nil {
		return fmt.Errorf("%w: %w", errRequestRefused, err)
	}
	return nil
}

var errRequestRefused = errors.New("the new device does not fit the policy that this device follows, so nothing was answered or asked")

// expectDevice binds the code to the join's admin key and to the hash of the head that this run verified, so that an
// approver on another head than the new device's token names shows a code that does not match.
func expectDevice(joined *join.Joined, device string, nonce []byte, head policydoc.Parsed, pins *join.Pins) (*join.Expected, error) {
	return joined.ExpectDevice(device, nonce, head.Hash(), pins)
}

// HeadMoved is that the head that this run follows is not the head that the invite's seal was made under, so the code that the
// new device shows will not match. It is no refusal of the join: the caller warns the owner before [Approval.Reveal].
func (r *Approval) HeadMoved(opened *Opened) bool {
	return opened.sealVersion != r.head.Doc().Version
}

// refuseHelperQuorum is [ErrHelperQuorum] for a device whose admin key a signer helper holds, at a head whose admin threshold
// is above 1, and nil otherwise. It runs before the reveal, so [Approval.Reveal] sends no reveal that leads to a publish
// which such a device can't sign its part of.
func refuseHelperQuorum(head policydoc.Parsed, state keys.State) error {
	if threshold := head.Doc().AdminThreshold; threshold > 1 && state.HelperSignsAlone() {
		return fmt.Errorf("%w. Your policy needs %d admin keys to sign a change", ErrHelperQuorum, threshold)
	}
	return nil
}

// ApproveDevice is `tlmaccess device approve LABEL --json`: the approval, on this device, of a device invite for args.Label that
// any owner device made. args.InviteID, when it is set, is the ID of the invite that every run acts on. Steps 3 and 4 run under
// 1 hold of the owner lock, and the steps after them hold none.
func (p Publisher) ApproveDevice(ctx context.Context, args DeviceArgs) (DeviceResult, error) {
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	return p.approveDevice(ctx, args)
}

// ApproveDeviceInTerminal is `tlmaccess device approve LABEL` in a terminal. When exactly 1 live join request asks for label and
// the head does not hold its device it runs that request, and more than 1 is refused because the terminal can't tell which the
// owner means; otherwise it runs [Publisher.ApproveDevice] on the invite that the first run finds. Everything is said on
// Admin.Err, and Admin.Out holds nothing.
func (p Publisher) ApproveDeviceInTerminal(ctx context.Context, label string, wait time.Duration) error {
	if err := p.needDeviceTerminal(deviceFlowWords.approve, label, ""); err != nil {
		return err
	}
	p, in := p.atTerminal()
	requests, published, err := p.requestsFor(ctx, label)
	switch {
	case err != nil:
		return err
	case len(requests) == 1:
		return p.approveRequestInTerminal(ctx, in, requests[0], wait)
	case len(requests) > 1:
		for _, r := range requests {
			sayRequest(p.Admin.Err, r)
		}
		return fmt.Errorf("%w. Reject the ones that are not yours in the Tilism Access app, or wait until they end, 600 seconds after each was made", errRequestsForLabel)
	case published != nil:
		return p.showRequestAgainInTerminal(ctx, *published)
	}
	res, err := p.approveDevice(ctx, DeviceArgs{Label: label, Wait: wait})
	if err != nil {
		return err
	}
	return p.inTerminal(ctx, in, res, wait)
}

// needDeviceTerminal refuses the terminal form of command for label before anything is opened: a label that is no account
// name ([UsageError]), and a run with no terminal, because the owner types the code there.
func (p Publisher) needDeviceTerminal(command, label, jsonFlags string) error {
	if err := validDeviceLabel(label); err != nil {
		return err
	}
	word := canon.ShellWord(label)
	return p.needTerminal(fmt.Sprintf("%s %s asks for the pairing code that the new device shows, and a program runs %[1]s %[2]s %s--json", command, word, jsonFlags), command+" "+word)
}

// atTerminal is p for a terminal form, with in, the 1 reader of every answer: Admin.In is read 1 byte at a time so that no
// answer reads past its own line, and Admin.Out is Admin.Err, so that nothing but a token reaches stdout.
func (p Publisher) atTerminal() (Publisher, *bufio.Reader) {
	in := bufio.NewReader(byteReader{p.Admin.In})
	p.Admin.Out, p.Admin.In = p.Admin.Err, in
	return p, in
}

// inTerminal answers each document of 1 invite's runs as the app does, rerunning [Publisher.approveDevice] with the answer's
// flag until a document has an end. A follow is retried only until the invite's expires plus [waitGrace], because a service that
// refuses the follow of an approved invite would otherwise hold the command for ever. A no at the warning cancels the invite and
// reveals nothing.
func (p Publisher) inTerminal(ctx context.Context, in *bufio.Reader, res DeviceResult, wait time.Duration) error {
	label := canon.ShellWord(res.Label)
	waitSaid := false
	for res.End == "" {
		args := DeviceArgs{Label: res.Label, Wait: wait, InviteID: res.Invite.ID}
		switch res.Waiting {
		case DeviceWaitJoin:
			if !waitSaid {
				say(p.Admin.Err, "Waiting for %s to join until %s. Ctrl-C stops the wait and leaves the invite open, and %s %[1]s on any of your devices takes it up.\n", label, Clock(res.Invite.Expires), deviceFlowWords.approve)
				waitSaid = true
			}
		case DeviceWaitFollow:
			if !p.Admin.Now().Before(res.Invite.Expires.Add(waitGrace)) {
				return fmt.Errorf("%w, and the wait for the invite for %s ended at %s, so this command stops trying. Run tlmaccess status to check whether %[2]s was added", res.Refusal, label, Clock(res.Invite.Expires.Add(waitGrace)))
			}
			say(p.Admin.Err, "%v. Trying again.\n", res.Refusal)
		case DeviceWaitHeadMoved:
			switch yes, err := p.Admin.Confirm(in, "Your policy changed after the invite was made, so the code that the new device shows will not match. Go on anyway?"); {
			case err != nil:
				return err
			case yes:
				args.Continue = true
			default:
				args.Cancel = true
			}
		case DeviceWaitCode:
			asked := res
			args.CodeStdin, args.askCode = true, func() { saidCode(p.Admin.Err, asked) }
		}
		var err error
		if res, err = p.approveDevice(ctx, args); err != nil {
			return err
		}
	}
	return p.endInTerminal(res)
}

// saidCode is what a terminal says for res, a document that waits for the code. In `device approve` it names the device that
// made the invite and when, so that an invite that the owner did not make stands out before each question.
func saidCode(w io.Writer, res DeviceResult) {
	switch res.CodeResult {
	case DeviceCodeTypo:
		sayNotACode(w)
	case DeviceCodeDiffers:
		sayCodeDiffers(w, "the "+deviceFlowWords.party, res.TriesLeft)
	}
	if by := res.Invite.InvitedBy; by != nil {
		maker := canon.ShellWord(by.Device)
		say(w, "Your device %s made this invite at %s. If you did not make it there, press Ctrl-C and run %s, and then run %s %s, so that its key can't make the next invite.\n",
			maker, Clock(by.At), deviceFlowWords.cancel(canon.ShellWord(res.Label)), deviceFlowWords.revoke, maker)
	}
	say(w, "Type the pairing code that the new device shows: ")
}

// endInTerminal is nil for `joined`, which it says on Admin.Err, and for every other end an error that says how the invite
// ended.
func (p Publisher) endInTerminal(res DeviceResult) error {
	label := canon.ShellWord(res.Label)
	var ended error
	switch res.End {
	case DeviceEndJoined:
		if res.Refusal != nil {
			say(p.Admin.Err, "%v\n", res.Refusal)
		}
		say(p.Admin.Err, "%s is in your policy. On the new device, tlmaccess init finishes the setup.\n", label)
		return nil
	case DeviceEndApproveElsewhere:
		ended = fmt.Errorf("the new device shows the pairing code of %q, whose reveal came first, so run %s %s on %[1]q and not here", res.Approver, deviceFlowWords.approve, label)
	case DeviceEndMismatch:
		ended = fmt.Errorf("%w, and the 3rd code that differed cancelled the invite for %s. Run %s %[2]s to invite it again", join.ErrMismatch, label, deviceFlowWords.add)
	default:
		ended = fmt.Errorf("the invite for %s ended %s. Run %s %[1]s to invite it again", label, res.End, deviceFlowWords.add)
	}
	return oneLine(res.Refusal, ended)
}

func (p Publisher) approveDevice(ctx context.Context, args DeviceArgs) (DeviceResult, error) {
	if err := validDeviceLabel(args.Label); err != nil {
		return DeviceResult{}, err
	}
	run := &deviceRun{p: p, args: args, deadline: p.Admin.Now().Add(args.Wait), book: approveBook{}}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return run.findInvite(ctx, paths, s) }); err != nil {
		return DeviceResult{}, err
	}
	return run.finish(ctx)
}

// findInvite follows the head under the owner lock and finds the invite that [pickDeviceInvite] picks, with its record. Every
// refusal comes before anything is revealed, pinned or cancelled, and those of the listing before anything is read with
// OwnerGetInvite or recorded.
func (r *deviceRun) findInvite(ctx context.Context, paths localstate.Paths, s *keys.State) error {
	a, err := r.p.followDevice(ctx, paths, s, r.args.Label)
	if err != nil {
		return err
	}
	r.sess, r.base = a.sess, a.head.Doc()
	rows, err := a.sess.namedRows(ctx, r.args.Label)
	if err != nil {
		return err
	}
	row, err := pickDeviceInvite(rows, r.args.Label, r.args.InviteID, r.args.Cancel)
	if err != nil {
		return err
	}
	id, label := row.GetInviteId(), canon.ShellWord(r.args.Label)
	rec, found, err := r.recordOf(paths.Owner, id)
	switch {
	case err != nil:
		return err
	case !found && r.args.InviteID != "":
		return fmt.Errorf("this device holds no record of the invite %s for %s, which only a document that this device printed names, so it acts on nothing. Run tlmaccess device approve %s with no --invite-id", id, label, label)
	case !found && !openRow(row):
		return fmt.Errorf("%w for %s. Run tlmaccess device add %[2]s to make one", ErrNoOpenInvite, label)
	case found:
		r.rec, r.step = rec, deviceShow
		if rec.End != "" && (!r.args.Cancel || !openRow(row)) {
			return nil
		}
		if rec.End == "" && holdsJoin(a.head.Doc(), r.rec) {
			return r.markHeld(ctx, paths.Owner, func(rec *join.AddRecord) { rec.End = DeviceEndJoined })
		}
		if !openRow(row) {
			return r.endOfListed(ctx, a, paths, s, id)
		}
	}
	return r.takeListed(ctx, a, paths, s, id, found)
}

// recordOf is the record that this device holds of the invite id: the add record when this device's `device add` made the
// invite, and the approve record otherwise. A device keeps 1 record of an invite, so that an end that either form records is
// the end that the other form's publish meets.
func (r *deviceRun) recordOf(owner, id string) (join.AddRecord, bool, error) {
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return join.AddRecord{}, false, err
	}
	add, found, err := store.ReadAdd(r.args.Label)
	if err != nil {
		return join.AddRecord{}, false, err
	}
	if found {
		inv, err := recordedInvite(add)
		switch {
		case err != nil:
			return join.AddRecord{}, false, err
		case inv.ID == id:
			r.book = addApproveBook{}
			return add, true, nil
		}
	}
	rec, found, err := store.ReadApprove(r.args.Label, id)
	return approveHeld(rec), found, err
}

func (r *deviceRun) takeListed(ctx context.Context, a *Approval, paths localstate.Paths, s *keys.State, id string, recorded bool) error {
	want := join.Want{InviteID: id}
	if recorded {
		want.Doc = r.rec.Invite
	}
	stored, err := coordinator.OwnerGetInvite(ctx, a.sess.service, a.sess.tenant, a.sess.read, id)
	if err != nil {
		return fmt.Errorf("the invite for %s could not be read, so nothing was opened: %w", canon.ShellWord(r.args.Label), err)
	}
	verified, by, err := a.verifyDeviceInvite(ctx, stored, want)
	if err != nil {
		return err
	}
	inv, _ := verified.DeviceInvite()
	a.approves(join.Want{InviteID: id, Doc: stored.GetInvite().GetPayload()}, time.Unix(int64(inv.Expires), 0)) //nolint:gosec // G115: DecodeDeviceInvite holds expires to 2^53-1
	if !recorded {
		r.rec = approveHeld(join.ApproveRecord{Label: r.args.Label, InviteID: id, Invite: a.want.Doc, Version: sealVersion(stored), InvitedBy: by})
		if err := r.book.write(paths.Owner, r.rec); err != nil {
			return err
		}
	}
	if r.args.Cancel {
		r.step = deviceCancel
		return nil
	}
	if err := a.CheckSeal(ctx, paths, s, stored, verified); err != nil {
		return err
	}
	r.a, r.step = a, deviceAwait
	return nil
}

// sealVersion is the version of the head that stored's seal was made under, or 0 for a seal that no tlmaccess makes.
func sealVersion(stored *ownerv1.StoredInvite) uint64 {
	seal, err := agentdoc.DecodeSeal(stored.GetSeal())
	if err != nil {
		return 0
	}
	return seal.Version
}

// endOfListed takes the end of a recorded invite that the listing shows ended from the state that the service serves:
// CANCELLED is [DeviceEndCancelled], EXPIRED is [DeviceEndExpired]. APPROVED, whose join the head does not hold, is refused,
// and so is any other state, because the listing and the invite disagree.
func (r *deviceRun) endOfListed(ctx context.Context, a *Approval, paths localstate.Paths, s *keys.State, id string) error {
	label := canon.ShellWord(r.args.Label)
	stored, err := coordinator.OwnerGetInvite(ctx, a.sess.service, a.sess.tenant, a.sess.read, id)
	switch {
	case err != nil:
		return fmt.Errorf("the invite for %s could not be read, so nothing was recorded: %w", label, err)
	case !bytes.Equal(stored.GetInvite().GetPayload(), r.rec.Invite):
		return fmt.Errorf("the coordination service serves another invite than this device recorded for %s, so nothing was recorded: %w", label, join.ErrNotThisInvite)
	}
	var end string
	//nolint:exhaustive // the default arm refuses every state that is not an end
	switch state := stored.GetState(); state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		end = DeviceEndCancelled
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		end = DeviceEndExpired
	case ownerv1.InviteState_INVITE_STATE_APPROVED:
		return r.approvedNotHeld()
	default:
		return fmt.Errorf("the coordination service lists the invite for %s as ended and serves it as %s, so nothing was recorded", label, state)
	}
	return r.endHeld(ctx, paths, s, end)
}

// isAgentInvite is whether stored holds an agent's invite, by its form alone, before any signature is read, so that
// every reader of a listing tells the 2 kinds apart the same way.
func isAgentInvite(stored *ownerv1.StoredInvite) bool {
	_, err := agentdoc.DecodeInvite(stored.GetInvite().GetPayload())
	return err == nil
}

// verifyDeviceInvite verifies the invite that stored serves, alone, under the read keys of the head that the run holds, and
// returns it with the device whose read key signed it. It holds the served invite to the bytes and invite_id that want holds,
// because a listing row is advisory and the invite's own bytes decide ([join.ErrNotThisInvite]).
func (r *Approval) verifyDeviceInvite(ctx context.Context, stored *ownerv1.StoredInvite, want join.Want) (agentdoc.VerifiedInvite, string, error) {
	label := canon.ShellWord(r.name)
	if isAgentInvite(stored) {
		return agentdoc.VerifiedInvite{}, "", fmt.Errorf("the open invite for %s is an agent's invite, so this device approves no device for it. Run tlmaccess agent approve %[1]s, which approves it", label)
	}
	want.Tenant, want.Label = r.sess.tenant, r.name
	verified, by, err := want.VerifyInvite(ctx, r.v, r.head.Doc(), stored)
	switch {
	case errors.Is(err, join.ErrNotThisInvite):
		return agentdoc.VerifiedInvite{}, "", fmt.Errorf("the coordination service serves another invite than the invite %s that this device lists or recorded for %s, so nothing was opened: %w", want.InviteID, label, err)
	case err != nil:
		return agentdoc.VerifiedInvite{}, "", fmt.Errorf("the invite that the coordination service serves for %s is not one that this device approves, so nothing was opened: %w", label, err)
	}
	return verified, by, nil
}

// pickDeviceInvite picks from rows, newest first, the invite that a run acts on: with no id the 1 open or joined row, more than
// 1 being refused, or else the newest row. With id it refuses, in this order, id listed twice, another open or joined row of
// label unless --cancel of an open or joined id, and no row id. So an app that reran with an ended invite's ID is never moved
// onto the newer invite.
func pickDeviceInvite(rows []*ownerv1.InviteRow, label, id string, cancel bool) (*ownerv1.InviteRow, error) {
	quoted := canon.ShellWord(label)
	var open, named []*ownerv1.InviteRow
	var other *ownerv1.InviteRow
	for _, row := range rows {
		if openRow(row) {
			open = append(open, row)
			if other == nil && row.GetInviteId() != id {
				other = row
			}
		}
		if row.GetInviteId() == id {
			named = append(named, row)
		}
	}
	if id == "" {
		switch {
		case len(open) > 1:
			return nil, fmt.Errorf("%w: %d for %s. Run %s", ErrOpenInvites, len(open), quoted, deviceFlowWords.cancelEach(quoted))
		case len(open) == 1:
			return open[0], nil
		case len(rows) > 0:
			return rows[0], nil
		}
		return nil, fmt.Errorf("%w for %s. Run tlmaccess device add %[2]s to make one", ErrNoOpenInvite, quoted)
	}
	switch {
	case len(named) > 1:
		return nil, fmt.Errorf("the coordination service lists the invite %s for %s twice, which no service does, so this device acts on nothing", id, quoted)
	case other != nil && (!cancel || len(named) == 0 || !openRow(named[0])):
		return nil, fmt.Errorf("the coordination service lists the open invite %s for %s, which is not the invite %s, so this device acts on nothing. Run tlmaccess device approve %[2]s with no --invite-id to see it", other.GetInviteId(), quoted, id)
	case len(named) == 0:
		return nil, fmt.Errorf("the coordination service lists no invite %s for %s, so this device acts on nothing", id, quoted)
	}
	return named[0], nil
}

type approveBook struct{}

func (b approveBook) held(owner string, held join.AddRecord) (join.AddRecord, error) {
	inv, err := b.invite(held)
	if err != nil {
		return join.AddRecord{}, err
	}
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return join.AddRecord{}, err
	}
	rec, found, err := store.ReadApprove(held.Label, inv.ID)
	switch {
	case err != nil:
		return join.AddRecord{}, err
	case !found || !bytes.Equal(rec.Invite, held.Invite):
		return join.AddRecord{}, errRecordChanged
	}
	return approveHeld(rec), nil
}

func (b approveBook) write(owner string, rec join.AddRecord) error {
	inv, err := b.invite(rec)
	if err != nil {
		return err
	}
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return err
	}
	return store.WriteApprove(join.ApproveRecord{
		Label: rec.Label, InviteID: inv.ID, Invite: rec.Invite, Version: rec.HeadVersion, InvitedBy: rec.InvitedBy,
		JoinKey: rec.JoinKey, JoinReadKey: rec.JoinReadKey, Approver: rec.Approver, KeptChange: rec.KeptChange, End: rec.End,
	})
}

func (approveBook) invite(rec join.AddRecord) (DeviceInvite, error) { return approvedInvite(rec) }

type addApproveBook struct{ addBook }

func (addApproveBook) invite(rec join.AddRecord) (DeviceInvite, error) { return approvedInvite(rec) }

// approvedInvite is [recordedInvite] with no anchor check, because only the device that made the invite knows its head, and
// with the device that made the invite and when, so that an invite that the owner did not make stands out.
func approvedInvite(rec join.AddRecord) (DeviceInvite, error) {
	inv, err := recordedInvite(rec)
	if err != nil {
		return DeviceInvite{}, err
	}
	doc, err := agentdoc.DecodeDeviceInvite(rec.Invite)
	if err != nil {
		return DeviceInvite{}, err
	}
	inv.InvitedBy = &Inviter{Device: rec.InvitedBy, At: time.Unix(int64(doc.TS), 0)} //nolint:gosec // G115: DecodeDeviceInvite holds ts to 2^53-1
	return inv, nil
}

func approveHeld(rec join.ApproveRecord) join.AddRecord {
	return join.AddRecord{
		Label: rec.Label, Invite: rec.Invite, HeadVersion: rec.Version, InvitedBy: rec.InvitedBy, FileWritten: true, Stood: true,
		JoinKey: rec.JoinKey, JoinReadKey: rec.JoinReadKey, Approver: rec.Approver, KeptChange: rec.KeptChange, End: rec.End,
	}
}
