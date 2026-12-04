package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

var errRequestsForLabel = errors.New("more than 1 new device asks to join under this name, so nothing was answered or asked")

// requestsFor is the live join requests that verified and ask for label, under a head that this device follows. A
// coordination service that does not serve join requests has none.
func (p Publisher) requestsFor(ctx context.Context, label string) ([]PendingRequest, error) {
	p.Admin.Out = io.Discard
	a := &Approval{p: p, rules: deviceRules}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	var listed Pending
	switch err := a.listRequests(ctx, &listed); {
	case coordinator.Unimplemented(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var named []PendingRequest
	for _, r := range listed.Requests {
		if r.Label == label {
			named = append(named, r)
		}
	}
	return named, nil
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
