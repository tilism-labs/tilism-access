package publish

import (
	"bufio"
	"context"
	"errors"
	"io"

	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

var errJoinNoTerminal = errors.New("a device token asks you to confirm its account, which needs a terminal. A program joins with tlmaccess init --device-token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --signer-cmd CMD --read-signer-cmd CMD2 --pub FILE --json")

var errJoinNotConfirmed = errors.New("not confirmed, so nothing was written. Check with the owner of the inviting device that the token is the one that the device shows, and run tlmaccess init --token again")

const joinAccountIntro = "This token joins this device to the account"

// joinDeviceInTerminal is `tlmaccess init --token` or `--token-file FILE` with a device token: the app's form, with the person's
// answers in place of flags. The token is typed with no echo or read from a file, never from stdin, and the person confirms its
// account before the owner state is opened or written.
func (p Publisher) joinDeviceInTerminal(ctx context.Context, in machine.SetupInput, test joinTest) error {
	term := &deviceJoinTerminal{out: p.Admin.Out, errOut: p.Admin.Err}
	start, err := p.startTerminalJoin(ctx, in, term.show)
	if err != nil {
		return err
	}
	defer start.close()
	term.sayNoBaseline(start)
	for {
		err := p.passDeviceJoin(ctx, in, start, test)
		if !errors.Is(err, machine.ErrSetupWaiting) || term.ended {
			return err
		}
		if start, err = start.reread(in.Paths.Owner); err != nil {
			return err
		}
	}
}

func (p Publisher) startTerminalJoin(ctx context.Context, in machine.SetupInput, show func(deviceJoinDoc, error) error) (deviceJoinStart, error) {
	if !p.Admin.Terminal {
		return deviceJoinStart{}, errJoinNoTerminal
	}
	tok, helper, held, err := p.terminalToken(ctx, in)
	if err != nil {
		return deviceJoinStart{}, err
	}
	input := bufio.NewReader(p.Admin.In)
	switch yes, err := p.Admin.ConfirmAccount(input, tok.Account(), joinAccountIntro); {
	case err != nil:
		tok.Forget()
		return deviceJoinStart{}, err
	case !yes:
		tok.Forget()
		return deviceJoinStart{}, errJoinNotConfirmed
	}
	return p.lockedStart(ctx, in, tok, show, p.pinTerminalKeys(in, input, helper, held))
}

// terminalToken is the device token of the terminal's form and the helper that the flags name, and writes nothing. With
// `--token-file FILE` a helper that reads a token by `read-token` has to read FILE's, because FILE is the token that init routed
// and the person named.
func (p Publisher) terminalToken(ctx context.Context, in machine.SetupInput) (join.DeviceToken, *keys.JoinHelper, signer.Held, error) {
	switch {
	case in.Owner.SignerCmd == "":
		tok, err := setupDeviceToken(in)
		return tok, nil, signer.Held{}, err
	case in.TokenPrompt:
		return p.helperToken(ctx, in)
	}
	tok, err := setupDeviceToken(in)
	if err != nil {
		return join.DeviceToken{}, nil, signer.Held{}, err
	}
	helper, held, err := p.fileTokenHelper(ctx, in, tok)
	if err != nil {
		tok.Forget()
		return join.DeviceToken{}, nil, signer.Held{}, err
	}
	return tok, &helper, held, nil
}

func (p Publisher) fileTokenHelper(ctx context.Context, in machine.SetupInput, tok join.DeviceToken) (keys.JoinHelper, signer.Held, error) {
	helper, err := p.Admin.TerminalJoinHelper(ctx, in.Owner)
	if err != nil {
		return keys.JoinHelper{}, signer.Held{}, err
	}
	held, err := heldOfToken(helper.Gate, tok)
	return helper, held, err
}

// helperToken asks the pinned helper `follow` and then `read-token`, and asks the person for the token only after an `unknown
// command` to either, so the owner gives the token once. A helper that holds a recovery baseline is refused before it is asked
// for the token, because no join gives it its baseline.
func (p Publisher) helperToken(ctx context.Context, in machine.SetupInput) (join.DeviceToken, *keys.JoinHelper, signer.Held, error) {
	helper, err := p.Admin.TerminalJoinHelper(ctx, in.Owner)
	if err != nil {
		return join.DeviceToken{}, nil, signer.Held{}, err
	}
	held, follows, err := askHeld(helper.Gate)
	switch {
	case err != nil:
		return join.DeviceToken{}, nil, signer.Held{}, err
	case held.Recovery:
		return join.DeviceToken{}, nil, signer.Held{}, errSignerFollows
	}
	line, reads := "", false
	if follows {
		if line, reads, err = helperTokenLine(helper.Gate); err != nil {
			return join.DeviceToken{}, nil, signer.Held{}, err
		}
	}
	if !reads {
		tok, err := setupDeviceToken(in)
		return tok, &helper, held, err
	}
	tok, err := join.DecodeDeviceToken(line)
	if err != nil {
		return join.DeviceToken{}, nil, signer.Held{}, err
	}
	if held.None() || held.Anchor {
		held = tokenAnchor(tok)
	}
	return tok, &helper, held, nil
}

func setupDeviceToken(in machine.SetupInput) (join.DeviceToken, error) {
	text, err := in.Token()
	if err != nil {
		return join.DeviceToken{}, err
	}
	return join.DecodeDeviceToken(text)
}

// pinTerminalKeys is the key step of the terminal's form, which reads the person's answers from input. helper is nil for a key
// that this CLI makes, which signs in this process and so holds nothing.
func (p Publisher) pinTerminalKeys(in machine.SetupInput, input *bufio.Reader, helper *keys.JoinHelper, held signer.Held) pinKeys {
	return func(ctx context.Context, s keys.State, start *deviceJoinStart) error {
		var err error
		start.keys, start.admin, start.saveKeys, err = p.Admin.TerminalJoinKeys(ctx, input, helper, start.token.Account(), in.Paths.Owner, start.token.Label(), s)
		if err != nil || helper == nil {
			return err
		}
		start.held, err = heldFor(held, start.token.JoinAnchor(), start.ours)
		return err
	}
}

func (s deviceJoinStart) reread(owner string) (deviceJoinStart, error) {
	rec, ours, state, err := readOwnerJoin(owner, s.token)
	if err != nil {
		return s, err
	}
	s.rec, s.ours, s.state = rec, ours, state
	return s, nil
}

// deviceJoinTerminal says in sentences what the app's form prints as documents. ended is set once a document is the join's end,
// or a refusal that only the person clears, so that no pass follows it.
type deviceJoinTerminal struct {
	out, errOut io.Writer
	codeSaid    bool
	ended       bool
}

func (t *deviceJoinTerminal) sayNoBaseline(start deviceJoinStart) {
	if start.keys.Admin.IsExecHelper() && !start.signerFollows() {
		say(t.out, "%s.\n", signerKeepsNoBaseline)
	}
}

const signerKeepsNoBaseline = "This helper keeps no baseline of your policy, so this key can't sign a later publish with it"

// show answers the document of 1 end of a pass: a document that waits goes on to the next pass and says the code once, and a
// join that is done, an end, or a helper that refused to follow ends the run. The document of a stop says nothing, because the
// error is the line.
func (t *deviceJoinTerminal) show(doc deviceJoinDoc, refusal error) error {
	label := doc.Key.Label
	switch {
	case doc.End != nil:
		t.ended = true
		t.sayEnd(doc, *doc.End, refusal)
	case doc.Code != nil && !t.codeSaid:
		t.codeSaid = true
		say(t.out, "Your pairing code is %s. Type it on %s to approve this device.\n", *doc.Code, *doc.Approver)
		say(t.out, "Waiting for %s to approve it. Ctrl-C stops the wait, and running the same command again goes on.\n", *doc.Approver)
	case doc.Retry != nil && (*doc.Retry == retryHelperAhead || *doc.Retry == retryHelperRefused):
		t.ended = true
		say(t.errOut, "The signer did not follow the chain: %v. Run the same command again once that is dealt with.\n", followAdvice(refusal, label))
	case refusal != nil:
		say(t.errOut, "%v. Trying again.\n", refusal)
	}
	return nil
}

func (t *deviceJoinTerminal) sayEnd(doc deviceJoinDoc, end string, refusal error) {
	label := doc.Key.Label
	if end == endJoined {
		say(t.out, "This device is joined as %s, and its keys are in your account's policy.\n", label)
		return
	}
	if refusal != nil {
		say(t.errOut, "tlmaccess: %v\n", refusal)
	}
	switch {
	case end == endRevealRefused:
		say(t.errOut, "A device answered with a reveal that does not match the invite, so no code was shown and the join stops. Cancel the invite on the inviting device, and invite again.\n")
	case end == endRefused:
		say(t.errOut, "The join was refused, and every run of this token meets the same refusal until you do what the line above says. When it is the key list that was refused, this account already holds this device's keys, so the approver refuses a new invite until the revoke that the line names has landed.\n")
	case end == endOffChain:
		say(t.errOut, "This device is not on your owner's chain: it parted from it at version %d. A rerun won't help. %s.\n", *doc.ForkAt, offChainAdvice(doc, label))
	case !doc.JoinSent:
		say(t.errOut, "The invite %s before this device joined, so nothing was joined. Make a new device invite on the inviting device.\n", inviteEndWords[end])
	default:
		say(t.errOut, "The invite %s before this device was in your policy. Run the same command again with the same token to finish the join if a later publish adds this device's keys, or run tlmaccess key revoke %s on another of your devices to remove them.\n", inviteEndWords[end], label)
	}
}

// offChainAdvice is the way back for doc, the document of the end `off-chain`. A fork that the signer refused needs a new
// admin key, and otherwise a new invite joins the device with the same keys, but only after their revoke has landed, because
// the approver refuses a second join while the head still holds them.
func offChainAdvice(doc deviceJoinDoc, label string) string {
	if doc.ForkBy != nil && *doc.ForkBy == forkBySigner {
		return signerForkAdvice(label)
	}
	return "Run tlmaccess key revoke " + label + " on another of your devices, and once that revoke has landed, make a new device invite on the inviting device and join with its token, which keeps this device's keys"
}

var inviteEndWords = map[string]string{endCancelled: "was cancelled", endExpired: "ended"}
