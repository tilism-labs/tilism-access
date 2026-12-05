package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Refusals of the sign-in join's begin. None repeats a flag's value.
var (
	errSigninJoinPublished  = errors.New("this device is already an owner device with a published policy, and a sign-in join adds a new one, so nothing was written. Use another state directory (tilism --state DIR) to join by sign-in")
	errSigninJoinNewAccount = errors.New("this device is setting up a new account as its owner, and a sign-in join joins an account that exists, so nothing was written. Use another state directory (tilism --state DIR) to join by sign-in")
	errSigninJoinInvite     = errors.New("this device's join of a device invite has not ended, and a sign-in join never cuts across it, so nothing was written. Run that join again until it ends, or cancel that invite on the inviting device")
	errSigninJoinLive       = errors.New("this device's sign-in join has not ended, and a second one never replaces it, so nothing was written. Run that sign-in's finish again until it ends")
)

const signinJoinRunVersion = 1

// signinJoinRun is what the begin keeps for the finish, including the PKCE verifier, which no output carries. The finish takes
// the service from here and from no flag, so that it redeems the code at the service that the app's screen showed before the
// browser opened.
type signinJoinRun struct {
	V        int    `json:"v"`
	Verifier string `json:"verifier"`
	URL      string `json:"url"`
	Pin      string `json:"pin"`
	Console  string `json:"console"`
	Label    string `json:"label"`
}

type signinJoinBeginDoc struct {
	V   int    `json:"v"`
	URL string `json:"url"`
}

// SigninJoin is `tilism init --join-signin`, the new device's side of a sign-in join, which runs only in a call or a
// child process of the app. The caller holds the mode lock, and in.SigninJoin is set.
func (p Publisher) SigninJoin(ctx context.Context, in machine.SetupInput) error {
	switch f := in.SigninJoin; {
	case f.Begin:
		return p.beginSigninJoin(ctx, in)
	case f.AppCodeStdin || f.AppCodeFile != "":
		return p.redeemSigninJoin(ctx, in)
	case in.Confirmed.Tenant != "":
		return p.confirmSigninJoin(ctx, in)
	}
	return p.continueSigninJoin(ctx, in)
}

// signinJoinService is the coordination service of a sign-in join, built from the URL and pin that the owner confirmed at the
// begin, since no account exists on this device yet for [keys.Account.Service] to read.
func signinJoinService(url, pin string) (*svc.Service, error) {
	s, err := svc.FromToken(url, pin)
	if err != nil {
		return nil, fmt.Errorf("the coordination service that was confirmed can't be used, so nothing was sent: %w", err)
	}
	return s, nil
}

// beginSigninJoin writes the PKCE verifier with the service to the run file, which replaces the file of an earlier begin so
// that only the newest challenge's code can redeem.
func (p Publisher) beginSigninJoin(ctx context.Context, in machine.SetupInput) error {
	service, err := signinJoinService(in.Confirmed.URL, in.Confirmed.Pin)
	if err != nil {
		return err
	}
	if err := policydoc.ValidConsoleURL(in.SigninJoin.Console); err != nil {
		return fmt.Errorf("--console is not the https origin of a console, so nothing was written: %w", err)
	}
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	owner := in.Paths.Owner
	s, err := signinJoinState(owner)
	if err != nil {
		return err
	}
	acct := keys.Account{Tenant: s.Tenant, URL: service.URL(), Pin: service.Pin().String()}
	k, g, err := p.Admin.PinJoinKeys(ctx, in.Owner, acct, s)
	if err != nil {
		return err
	}
	if err := checkJoinLabel(s, in.Owner.Label); err != nil {
		return err
	}
	key, err := p.Admin.JoinKey(ctx, in.Owner.Label, k, g)
	if err != nil {
		return err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Started); err != nil {
		return err
	}
	if err := keys.SaveJoinKeys(owner, key, k); err != nil {
		return err
	}
	return p.writeSigninJoinRun(owner, signinJoinRun{URL: service.URL(), Pin: service.Pin().String(), Console: in.SigninJoin.Console, Label: in.Owner.Label}, in.Owner.App)
}

// signinJoinState refuses a published state, the setup of a new account, and a device invite's join or an earlier sign-in join
// that has not ended. A device joins 1 account by 1 way at a time, and a live record holds the N and the anchor that its
// request committed to.
func signinJoinState(owner string) (keys.State, error) {
	rec, found, err := join.ReadDeviceJoin(owner)
	if err != nil {
		return keys.State{}, err
	}
	signin, signinFound, err := join.ReadSigninJoin(owner)
	if err != nil {
		return keys.State{}, err
	}
	s, err := keys.Load(owner)
	switch {
	case err != nil:
		return keys.State{}, err
	case s.Published:
		return keys.State{}, errSigninJoinPublished
	case s.NewAccount:
		return keys.State{}, errSigninJoinNewAccount
	case found && rec.End == "":
		return keys.State{}, errSigninJoinInvite
	case signinFound && signin.Ended == "":
		return keys.State{}, errSigninJoinLive
	}
	return s, nil
}

// writeSigninJoinRun draws the verifier of run, writes run to the run file and prints the begin's document with the
// hand-off's address. The verifier reaches the file alone.
func (p Publisher) writeSigninJoinRun(owner string, run signinJoinRun, inCall bool) error {
	verifier, err := readauth.NewVerifier()
	if err != nil {
		return err
	}
	challenge, err := readauth.S256(verifier)
	if err != nil {
		return err
	}
	client := handoff.ClientMac
	if inCall {
		client = handoff.ClientIPhone
	}
	u, err := handoff.AppURL(handoff.Input{Console: run.Console, Purpose: handoff.PurposeJoin, Challenge: challenge}, client)
	if err != nil {
		return err
	}
	run.V, run.Verifier = signinJoinRunVersion, verifier
	raw, err := json.Marshal(run)
	if err != nil {
		return err
	}
	if err := localstate.WriteFile(filepath.Join(owner, localstate.SigninJoinVerifierFile), raw); err != nil {
		return err
	}
	return jsondoc.Write(p.Admin.Out, signinJoinBeginDoc{V: 1, URL: u})
}
