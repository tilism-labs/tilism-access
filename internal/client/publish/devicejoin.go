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
	errOtherDeviceInvite = errors.New("this device holds the join of another device invite, and a device joins once, so this token was not used. Use another state directory (tilism --state DIR) to join with it")
	errPublishedOwner    = errors.New("this device is already an owner device with a published policy, and a device token joins a new one, so nothing was written. Use another state directory (tilism --state DIR) to join with this token")
	errNewAccountOwner   = errors.New("this device is setting up a new account as its owner, and a device token joins an account that exists, so nothing was written. Use another state directory (tilism --state DIR) to join with this token")
	errAnchorOfAnother   = errors.New("the signer holds the anchor of another device token, so nothing was joined. Compare this token on the inviting device and run the join again")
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
	start, err := p.startDeviceJoin(ctx, in)
	if err != nil {
		return err
	}
	defer start.close()
	switch {
	case start.done:
		return p.printDoneJoin(start)
	case start.state.Published:
		return p.markJoined(in.Paths, start.state, start.rec)
	}
	calls, err := join.NewDeviceCalls(start.token, p.Admin.Now, test.pause)
	if err != nil {
		return err
	}
	run := deviceJoinRun{p: p, in: in, start: start, calls: calls, wrote: test.wrote, pause: pause}
	if test.pause != nil {
		run.pause = test.pause
	}
	return run.join(ctx)
}

type deviceJoinStart struct {
	token join.DeviceToken
	keys  keys.JoinKeys
	admin *gate.Gate
	held  signer.Held
	lock  *localstate.OwnerLock
	rec   join.DeviceJoinRecord
	ours  bool
	state keys.State
	done  bool
}

func (s deviceJoinStart) signerFollows() bool { return !s.held.None() }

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
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		tok.Forget()
		return deviceJoinStart{}, err
	}
	start := deviceJoinStart{token: tok, lock: lock}
	if err := p.takeDeviceKeys(ctx, in, &start); err != nil {
		start.close()
		return deviceJoinStart{}, err
	}
	return start, nil
}

// takeDeviceKeys ends step 2 before any signer is loaded for a join that is done, with start.done set, and for a published
// state of this join, with start.done unset. Step 3 would refuse that state's other keys, which are the head's, as another
// device's.
func (p Publisher) takeDeviceKeys(ctx context.Context, in machine.SetupInput, start *deviceJoinStart) error {
	rec, found, err := join.ReadDeviceJoin(in.Paths.Owner)
	if err != nil {
		return err
	}
	ours := found && rec.Of(start.token)
	s, err := keys.Load(in.Paths.Owner)
	switch {
	case err != nil:
		return err
	case found && !ours:
		return errOtherDeviceInvite
	case s.Published && !ours:
		return errPublishedOwner
	case s.NewAccount:
		return errNewAccountOwner
	}
	start.rec, start.ours, start.state = rec, ours, s
	stored, err := machine.Read(in.Paths.Mode)
	if err != nil {
		return err
	}
	if start.done = ours && joinDone(rec, stored[machine.Owner]); start.done || s.Published {
		return nil
	}
	if start.keys, start.admin, err = p.Admin.PinJoinKeys(ctx, in.Owner, start.token.Account(), s); err != nil {
		return err
	}
	start.held, err = signerAnchor(start.admin, start.token, ours)
	return err
}

func joinDone(rec join.DeviceJoinRecord, mode machine.State) bool {
	return rec.End == endOffChain || (mode == machine.Done && rec.End == endJoined && rec.DoneHash != "")
}

// printDoneJoin prints the document of start's done join again from the state alone, and runs no signer and calls no
// service. It is exit 0 for `joined` and exit 3 for `off-chain`.
func (p Publisher) printDoneJoin(start deviceJoinStart) error {
	key, err := joinKeyOf(start.state, start.rec.Label)
	if err != nil {
		return err
	}
	if err := writeDeviceJoinDoc(p.Admin.Out, deviceJoinDocOf(key, start.rec, "", start.rec.End)); err != nil {
		return err
	}
	if start.rec.End == endOffChain {
		return machine.ErrSetupWaiting
	}
	return nil
}

// signerAnchor asks the admin key's signer behind g, with a `follow` of no entries, what it holds and returns it, or none for a
// signer that follows no chain. A `recovery` is refused on every run and a `policy` on any run but a rerun. A failure of
// `follow` other than `unknown command` is the run's refusal, because the answer decides whether the device's key ever gets a
// baseline.
func signerAnchor(g *gate.Gate, tok join.DeviceToken, rerun bool) (signer.Held, error) {
	held, err := g.Held()
	switch {
	case errors.Is(err, signer.ErrFollowUnsupported):
		return signer.Held{}, nil
	case err != nil:
		return signer.Held{}, fmt.Errorf("the signer did not say what it holds, so nothing was joined: %w", err)
	case held.None():
		return signerReadsToken(g, tok)
	case held.Anchor:
		if version, hash := tok.Anchor(); held.Version != version || held.Hash != hash {
			return signer.Held{}, errAnchorOfAnother
		}
	case held.Recovery || !rerun:
		return signer.Held{}, errSignerFollows
	}
	return held, nil
}

// signerReadsToken has the signer behind g read the device token from the owner, and that token must be tok, compared as its
// 10 words. `refusing to read a token` stops the run with the helper's reason, and FILE is never taken in its place.
func signerReadsToken(g *gate.Gate, tok join.DeviceToken) (signer.Held, error) {
	line, err := g.ReadToken()
	switch {
	case errors.Is(err, signer.ErrReadTokenUnsupported):
		return signer.Held{}, nil
	case err != nil:
		return signer.Held{}, fmt.Errorf("the signer did not read the device token, so nothing was joined: %w", err)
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
	version, hash := tok.Anchor()
	return signer.Held{Anchor: true, Version: version, Hash: hash}, nil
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
