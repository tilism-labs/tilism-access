package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

var errRequestsForLabel = errors.New("more than 1 new device asks to join under this name, so nothing was answered or asked")

var errKeptRequestsForLabel = errors.New("more than 1 request of a device that this device published has this name, so no confirmation code was shown")

// requestsFor is the live join requests that verified and ask for label and whose device the head does not hold yet. When
// none is left it also gives the request, if there is 1, whose device the head holds already, so that the terminal shows its
// confirmation code again and asks nothing.
func (p Publisher) requestsFor(ctx context.Context, label string) (open []PendingRequest, published *PendingRequest, err error) {
	p.Admin.Out = io.Discard
	a := &Approval{p: p, rules: deviceRules}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, nil, err
	}
	var listed Pending
	switch err := a.listRequests(ctx, &listed); {
	case coordinator.Unimplemented(err):
	case err != nil:
		return nil, nil, err
	}
	var held []PendingRequest
	for _, r := range listed.Requests {
		switch {
		case r.Label != label:
		case r.held:
			held = append(held, r)
		default:
			open = append(open, r)
		}
	}
	if len(open) > 0 {
		return open, nil, nil
	}
	published, err = a.publishedRequestFor(ctx, label, held)
	return nil, published, err
}

// publishedRequestFor is the request of label whose device the followed head holds, from the live ones and the kept ones
// ([Approval.heldKeptRequests]), or nil. A request that is both live and kept counts once.
func (a *Approval) publishedRequestFor(ctx context.Context, label string, held []PendingRequest) (*PendingRequest, error) {
	kept, err := a.heldKeptRequests(ctx)
	if err != nil {
		return nil, err
	}
	found := slices.Clone(held)
	for _, k := range kept {
		switch {
		case k.req.Decoded().Label != label:
			continue
		case slices.ContainsFunc(found, func(f PendingRequest) bool { return f.RequestID == k.req.ID() }):
			continue
		}
		identity, err := pendingIdentity(k.stored)
		if err != nil {
			return nil, err
		}
		found = append(found, pendingRequestOf(k.req.Decoded(), a.head, identity))
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
		return &found[0], nil
	}
	return nil, errKeptRequestsForLabel
}

type keptRequest struct {
	stored *ownerv1.StoredJoinRequest
	req    *join.Request
}

// heldKeptRequests is every kept request that verifies for this device's tenant and whose device the followed head holds, so
// one that a revoke removed is left out. A kept request that does not decode or verify is said in 1 line and skipped, so
// that it stops no other request.
func (a *Approval) heldKeptRequests(ctx context.Context) ([]keptRequest, error) {
	pins, err := join.OpenRequestPins(a.paths.Owner, a.p.Admin.Now())
	if err != nil {
		return nil, err
	}
	stored, undecoded, err := pins.KeptRequests()
	if err != nil {
		return nil, err
	}
	for _, bad := range undecoded {
		say(a.p.Admin.Err, "A kept join request was skipped: %v\n", bad)
	}
	var held []keptRequest
	for _, s := range stored {
		req, err := join.VerifyRequest(ctx, a.v, a.sess.tenant, s)
		switch {
		case didNotRun(ctx, err):
			return nil, fmt.Errorf("a kept join request could not be checked, so none was offered: %w", err)
		case err != nil || !requestDeviceHeld(a.head, req.Decoded()):
			continue
		}
		held = append(held, keptRequest{stored: s, req: req})
	}
	return held, nil
}

func (p Publisher) showRequestAgainInTerminal(ctx context.Context, req PendingRequest) error {
	res, err := p.approveJoinRequest(ctx, RequestArgs{Label: req.Label, RequestID: req.RequestID})
	switch {
	case err != nil:
		return err
	case res.End != DeviceEndJoined:
		return fmt.Errorf("the confirmation code of %s could not be shown again, because its request ended %q", canon.ShellWord(req.Label), res.End)
	}
	return p.endRequestInTerminal(res)
}

// approveRequestInTerminal asks y/N whether to approve the 1 live join request for LABEL. A no is the Reject, and a yes to the
// next question, whether the sign-in was not the owner's, is the Reject that also blocks the identity ([RequestArgs.NotMe]).
func (p Publisher) approveRequestInTerminal(ctx context.Context, in *bufio.Reader, req PendingRequest, wait time.Duration) error {
	sayRequest(p.Admin.Err, req)
	args := RequestArgs{Label: req.Label, RequestID: req.RequestID, Wait: wait}
	switch yes, err := p.Admin.Confirm(in, "Is this your new device? A no rejects it"); {
	case err != nil:
		return err
	case !yes:
		notMe, err := p.Admin.Confirm(in, "Was it not you who signed in to make this request? A yes also blocks that sign-in from your account until you lift the block")
		if err != nil {
			return err
		}
		args.Reject, args.NotMe = !notMe, notMe
	}
	waitSaid := false
	for {
		res, err := p.approveJoinRequest(ctx, args)
		if err != nil {
			return err
		}
		switch {
		case res.End != "":
			return p.endRequestInTerminal(res)
		case res.Waiting == RequestWaitReveal && !waitSaid:
			say(p.Admin.Err, "Waiting for the new device to show its pairing code. Ctrl-C stops the wait and leaves the request open until %s.\n", Clock(req.TS.Add(join.RequestLife)))
			waitSaid = true
		case res.Waiting == DeviceWaitCode:
			asked := res
			args.CodeStdin, args.askCode = true, func() { saidRequestCode(p.Admin.Err, asked) }
		}
	}
}

func sayRequest(w io.Writer, req PendingRequest) {
	say(w, "A new device asks to join as %s (it reports its key as %s) at %s, by the sign-in %s, as the coordination service says.\n",
		canon.ShellWord(req.Label), req.Kind, Clock(req.TS), identityWords(req.Identity))
	if !req.OwnHead {
		say(w, "It names another policy than the one that this device follows, so this device can't approve it.\n")
	}
}

// identityWords is the sign-in identity of a request in the owner's words. Its text is the service's, so it is quoted.
func identityWords(id PendingIdentity) string {
	shown := ""
	for _, s := range []*string{id.Email, id.Login, id.PasskeyLabel} {
		if s != nil {
			shown = " " + canon.Quote([]byte(*s))
		}
	}
	return id.Method + shown
}

func saidRequestCode(w io.Writer, res RequestResult) {
	switch res.CodeResult {
	case DeviceCodeTypo:
		sayNotACode(w)
	case DeviceCodeDiffers:
		sayCodeDiffers(w, "the new device", res.TriesLeft)
	}
	say(w, "Type the pairing code that the new device shows: ")
}

// endRequestInTerminal ends the terminal form at res: for `joined` it says the confirmation code for the owner to type on
// the new device, and every other end is an error that says how the request ended.
func (p Publisher) endRequestInTerminal(res RequestResult) error {
	label := canon.ShellWord(res.Label)
	switch res.End {
	case DeviceEndJoined:
		if res.Confirm == nil {
			return errors.New("the device was published and no confirmation code was made, so the new device can't finish. Run tilism key revoke " + label + " and sign in on it again")
		}
		say(p.Admin.Err, "%s is in your policy. Type this confirmation code on the new device: %s\n", label, res.Confirm.Text)
		return nil
	case RequestEndBlocked:
		say(p.Admin.Err, "The sign-in %s is blocked from your account, and the request of %s is gone. Lift the block in the Tilism Access app when you want that sign-in back.\n", identityWords(res.Request.Identity), label)
		return nil
	case DeviceEndCancelled:
		return oneLine(res.Refusal, fmt.Errorf("the join request of %s is cancelled, so the new device signs in again to ask once more", label))
	}
	return oneLine(res.Refusal, fmt.Errorf("the join request of %s ended %s, so the new device signs in again to ask once more", label, res.End))
}
