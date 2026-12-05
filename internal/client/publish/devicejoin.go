package publish

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// Refusals of the device-token form's steps 2 and 3. None repeats a byte of the token, of FILE or of what the helper
// answered.
var (
	errOtherDeviceInvite = errors.New("this device has joined the owner's account already through another device invite, so this token is not needed and was not used")
	errJoinWaits         = errors.New("this device's join of another device invite has not ended, and a second token never cuts across a join that waits, so this token was not used. Run the join of that invite again until it ends, or cancel that invite on the inviting device and run it once more")
	errSignerFork        = errors.New("this device's last join ended off the owner's chain at a version that its signer refused as a fork, so this token was not used")
	errPublishedOwner    = errors.New("this device is already an owner device with a published policy, and a device token joins a new one, so nothing was written. Use another state directory (tilism --state DIR) to join with this token")
	errNewAccountOwner   = errors.New("this device is setting up a new account as its owner, and a device token joins an account that exists, so nothing was written. Use another state directory (tilism --state DIR) to join with this token")
	errAnchorOfAnother   = errors.New("the signer holds the anchor of another join than this one, so nothing was joined. Run the join again from its start on this device")
	errSignerFollows     = errors.New("the signer already follows a policy, and the key of a new device follows none, so nothing was joined. Use a signer that has not followed a chain")
	errReadTokenOther    = errors.New("the signer read another device token than the one in the token file, so nothing was joined. Give the app the token that the inviting device shows")
)

const joinConfirmAgain = "Show the owner the account of the token in the token file, and run tilism init --device-token-file again with the account that the owner confirms"

// JoinDevice runs the new device's side of a device invite. It prints the document of a join that is done again, and
// otherwise ends at exit 0 with the document of `joined` or at exit 3 with the document of a join that waits or has ended.
// The caller holds the mode lock, and in.DeviceJoin is set.
func (p Publisher) JoinDevice(ctx context.Context, in machine.SetupInput) error {
	return p.joinDevice(ctx, in, joinTest{})
}

type joinTest struct {
	wrote func(step string) error
	pause func(ctx context.Context, d time.Duration) error
}

func (p Publisher) joinDevice(ctx context.Context, in machine.SetupInput, test joinTest) error {
	if in.DeviceJoin.Terminal() {
		return p.joinDeviceInTerminal(ctx, in, test)
	}
	start, err := p.startDeviceJoin(ctx, in)
	if err != nil {
		return err
	}
	defer start.close()
	return p.passDeviceJoin(ctx, in, start, test)
}

// passDeviceJoin is 1 run of the join from its start. It ends at the document of an end or of a wait, which is
// [machine.ErrSetupWaiting] unless the join is joined, or at an error, which [deviceJoinStart.stop] shows as the document of a
// stop once the join is recorded.
func (p Publisher) passDeviceJoin(ctx context.Context, in machine.SetupInput, start deviceJoinStart, test joinTest) error {
	owner := in.Paths.Owner
	var key keys.Key
	if start.ours {
		var err error
		if key, err = joinKeyOf(start.state, start.rec); err != nil {
			return start.stop(owner, key, start.rec, err)
		}
	}
	switch {
	case start.done:
		return p.printDoneJoin(start, key)
	case start.state.Published:
		return start.stop(owner, key, start.rec, p.markJoined(ctx, in, start.state, start.rec, start.show))
	}
	calls, err := join.NewDeviceCalls(start.token, p.Admin.Now, test.pause)
	if err != nil {
		if start.ours {
			return start.stop(owner, key, start.rec, err)
		}
		return err
	}
	run := deviceJoinRun{p: p, in: in, start: start, calls: calls, wrote: test.wrote, pause: pause}
	if test.pause != nil {
		run.pause = test.pause
	}
	return run.join(ctx, key)
}

type deviceJoinStart struct {
	token    join.DeviceToken
	keys     keys.JoinKeys
	admin    *gate.Gate
	saveKeys keys.JoinKeysSaver
	held     signer.Held
	lock     *localstate.OwnerLock
	rec      join.DeviceJoinRecord
	ours     bool
	state    keys.State
	done     bool
	show     func(doc deviceJoinDoc, refusal error) error
}

func (s deviceJoinStart) signerFollows() bool { return signerFollowsFrom(s.held) }

func signerFollowsFrom(held signer.Held) bool { return !held.None() }

func (s deviceJoinStart) close() {
	s.token.Forget()
	_ = s.lock.Release()
}

// startDeviceJoin is steps 1 to 3 of the device-token form, which write nothing. It refuses an owner state that this form did
// not write, and [keys.Admin.PinJoinKeys] refuses another account and other keys before the helper that holds them runs. The
// token is forgotten and the lock let go on every refusal.
func (p Publisher) startDeviceJoin(ctx context.Context, in machine.SetupInput) (deviceJoinStart, error) {
	tok, err := join.ReadDeviceTokenFile(in.DeviceJoin.File)
	if err != nil {
		return deviceJoinStart{}, err
	}
	if err := keys.CheckConfirmed(tok.Account(), in.Confirmed, joinConfirmAgain); err != nil {
		tok.Forget()
		return deviceJoinStart{}, err
	}
	return p.lockedStart(ctx, in, tok, p.jsonShow, p.pinAppKeys(in))
}

func (p Publisher) jsonShow(doc deviceJoinDoc, refusal error) error {
	if refusal != nil {
		say(p.Admin.Err, "tilism: %v\n", refusal)
	}
	return writeDeviceJoinDoc(p.Admin.Out, doc)
}

type pinKeys func(ctx context.Context, s keys.State, start *deviceJoinStart) error

func (p Publisher) pinAppKeys(in machine.SetupInput) pinKeys {
	return func(ctx context.Context, s keys.State, start *deviceJoinStart) error {
		k, g, err := p.Admin.PinJoinKeys(ctx, in.Owner, start.token.Account(), s)
		if err != nil {
			return err
		}
		start.keys, start.admin = k, g
		start.saveKeys = func(_ context.Context, dir string, key keys.Key) error { return keys.SaveJoinKeys(dir, key, k) }
		start.held, err = signerAnchor(g, start.token, start.ours)
		return err
	}
}

// lockedStart takes the owner lock for steps 2 and 3 and refuses what [Publisher.takeDeviceKeys] refuses. The token is
// forgotten and the lock let go on every refusal.
func (p Publisher) lockedStart(ctx context.Context, in machine.SetupInput, tok join.DeviceToken, show func(deviceJoinDoc, error) error, pin pinKeys) (deviceJoinStart, error) {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		tok.Forget()
		return deviceJoinStart{}, err
	}
	start := deviceJoinStart{token: tok, lock: lock, show: show}
	if err := p.takeDeviceKeys(ctx, in, &start, pin); err != nil {
		start.close()
		return deviceJoinStart{}, err
	}
	return start, nil
}

// readOwnerJoin refuses the owner state that this form did not write: the join record of another invite that tok may not
// replace ([newTokenReplaces]), a published state that holds no record of this join, and the setup of a new account. A record
// that tok replaces is read as no record of this join.
func readOwnerJoin(owner string, tok join.DeviceToken) (rec join.DeviceJoinRecord, ours bool, s keys.State, err error) {
	rec, found, err := join.ReadDeviceJoin(owner)
	if err != nil {
		return rec, false, s, err
	}
	ours = found && rec.Of(tok)
	if s, err = keys.Load(owner); err != nil {
		return rec, ours, s, err
	}
	if found && !ours {
		if err := newTokenReplaces(rec); err != nil {
			return rec, ours, s, err
		}
	}
	switch {
	case s.Published && !ours:
		return rec, ours, s, errPublishedOwner
	case s.NewAccount:
		return rec, ours, s, errNewAccountOwner
	}
	return rec, ours, s, nil
}

// newTokenReplaces is nil when a device token of another invite may replace rec, a join that ended without joining. It refuses
// a join with no end, so that a second token never cuts across a live join, a join that is done, and an `off-chain` end of the
// signer's ([errSignerFork]).
func newTokenReplaces(rec join.DeviceJoinRecord) error {
	switch {
	case rec.End == "":
		return errJoinWaits
	case rec.End == endJoined:
		return errOtherDeviceInvite
	case rec.End == endOffChain && rec.ForkBy == forkBySigner:
		return fmt.Errorf("%w. %s", errSignerFork, signerForkAdvice(rec.Label))
	}
	return nil
}

// signerForkAdvice is the way back for a device whose join ended `off-chain` at a fork that its signer refused. The helper
// never forgets that signer's baseline, so only a key of a signer that holds no baseline can join.
func signerForkAdvice(label string) string {
	return fmt.Sprintf("The signer of %s keeps a baseline off your owner's chain, so this key can't join again. %s, which holds no baseline", label, rejoinAdvice(label))
}

// takeDeviceKeys ends step 2 before any signer is loaded for a join that is done, with start.done set, and for a published
// state of this join, with start.done unset. Step 3 would refuse that state's other keys, which are the head's, as another
// device's.
func (p Publisher) takeDeviceKeys(ctx context.Context, in machine.SetupInput, start *deviceJoinStart, pin pinKeys) error {
	rec, ours, s, err := readOwnerJoin(in.Paths.Owner, start.token)
	if err != nil {
		return err
	}
	start.rec, start.ours, start.state = rec, ours, s
	stored, err := machine.Read(in.Paths.Mode)
	if err != nil {
		return err
	}
	if start.done = ours && joinDone(rec, stored[machine.Owner]); start.done || s.Published {
		return nil
	}
	return pin(ctx, s, start)
}

func joinDone(rec join.DeviceJoinRecord, mode machine.State) bool {
	return rec.End == endOffChain || (mode == machine.Done && rec.End == endJoined && rec.DoneHash != "")
}

// printDoneJoin prints the document of start's done join again from the state alone, and runs no signer and calls no service.
// It is exit 0 for `joined` and exit 3 for `off-chain`.
func (p Publisher) printDoneJoin(start deviceJoinStart, key keys.Key) error {
	if err := start.show(deviceJoinDocOf(key, start.rec, "", start.rec.End), nil); err != nil {
		return err
	}
	if start.rec.End == endOffChain {
		return machine.ErrSetupWaiting
	}
	return nil
}

// signerAnchor asks the admin key's signer behind g, with a `follow` of no entries, what it holds and returns it, which step
// 7's follow starts from. rerun is the only run whose signer may hold a baseline already.
func signerAnchor(g *gate.Gate, tok join.DeviceToken, rerun bool) (signer.Held, error) {
	held, err := heldOfToken(g, tok)
	if err != nil {
		return signer.Held{}, err
	}
	return heldFor(held, tok.JoinAnchor(), rerun)
}

func heldOfToken(g *gate.Gate, tok join.DeviceToken) (signer.Held, error) {
	held, follows, err := askHeld(g)
	switch {
	case err != nil || !follows:
		return signer.Held{}, err
	case held.None():
		return signerReadsToken(g, tok)
	}
	return held, nil
}

// askHeld sets follows false only for `unknown command`, a signer that keeps no baseline. Any other failure of `follow` is the
// run's refusal, because the answer decides whether the device's key ever gets a baseline.
func askHeld(g *gate.Gate) (held signer.Held, follows bool, err error) {
	held, err = g.Held()
	switch {
	case errors.Is(err, signer.ErrFollowUnsupported):
		return signer.Held{}, false, nil
	case err != nil:
		return signer.Held{}, false, fmt.Errorf("the signer did not say what it holds, so nothing was joined: %w", err)
	}
	return held, true, nil
}

// heldFor refuses an anchor that is not anchor, the head that a device token names or that a sign-in join's request committed to, because the
// owner compared another token or confirmed another run. A recovery baseline is refused on every run and a policy on any run but a rerun,
// because a key that already follows a chain is no new device's.
func heldFor(held signer.Held, anchor join.Anchor, rerun bool) (signer.Held, error) {
	switch {
	case held.Anchor:
		if held.Version != anchor.Version || held.Hash != anchor.Hash {
			return signer.Held{}, errAnchorOfAnother
		}
	case held.Recovery || (!held.None() && !rerun):
		return signer.Held{}, errSignerFollows
	}
	return held, nil
}

// signerReadsToken has the signer behind g read the device token from the owner, and that token must be tok, the token of
// FILE, compared as its 10 words.
func signerReadsToken(g *gate.Gate, tok join.DeviceToken) (signer.Held, error) {
	line, reads, err := helperTokenLine(g)
	if err != nil || !reads {
		return signer.Held{}, err
	}
	read, err := join.DecodeDeviceToken(line)
	if err != nil {
		return signer.Held{}, errReadTokenOther
	}
	defer read.Forget()
	same, err := sameDeviceToken(read, tok)
	if err != nil {
		return signer.Held{}, err
	}
	if !same {
		return signer.Held{}, errReadTokenOther
	}
	return tokenAnchor(tok), nil
}

// helperTokenLine returns the device token line that the signer behind g read from the owner, and reads is false for `unknown
// command`. `refusing to read a token` stops the run, and no token of this CLI's is taken in its place.
func helperTokenLine(g *gate.Gate) (line string, reads bool, err error) {
	line, err = g.ReadToken()
	switch {
	case errors.Is(err, signer.ErrReadTokenUnsupported):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("the signer did not read the device token, so nothing was joined: %w", err)
	}
	return line, true, nil
}

func tokenAnchor(tok join.DeviceToken) signer.Held {
	version, hash := tok.Anchor()
	return signer.Held{Anchor: true, Version: version, Hash: hash}
}

// sameDeviceToken reports whether a and b are 1 token, by their 1 spelling ([join.DeviceToken.Encode]). The texts hold the
// invite secret, so they are compared in constant time.
func sameDeviceToken(a, b join.DeviceToken) (bool, error) {
	ta, err := a.Encode()
	if err != nil {
		return false, err
	}
	tb, err := b.Encode()
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(ta), []byte(tb)) == 1, nil
}
