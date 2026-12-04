// Package handoff runs the CLI's side of the coordinator's sign-in hand-off for a sign-up, a sign-in join or an add. It
// opens the browser at the console's hand-off page with a PKCE challenge and takes the one-use code back by a loopback
// redirect, never by paste.
package handoff

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// DefaultWait is how long a run listens for the browser, the life of the coordinator's pending sign-in.
const DefaultWait = 600 * time.Second

const (
	PurposeSignUp = "signup"
	PurposeAdd    = "add"
	PurposeJoin   = "join"
)

// The pages that the browser's code request gets once its caller's use has returned. Neither holds the state, the code,
// the identity or the verifier.
const (
	donePage   = "You can close this tab.\n"
	failedPage = "This sign-in did not finish. Your terminal says why.\n"
)

var (
	ErrHandoffTimeout = errors.New("handoff: no browser finished the sign-in in time, so nothing was signed")
	// ErrInput is an [Input] that names no console origin, a purpose that the CLI doesn't start, a run that doesn't go with
	// its purpose, or a challenge outside its grammar. Nothing is opened for it.
	ErrInput = errors.New("handoff: the sign-in can't start")
)

// Input is what 1 hand-off is for. Console is the console's origin, which the caller took from its verified head or from
// what the owner confirmed, never derived from another field.
type Input struct {
	Console   string
	Purpose   string
	Tenant    string
	Run       string
	Challenge string
	Open      loopback.Opener
	Wait      time.Duration
}

// Got is what the hand-off's redirect carried: the one-use code, the provider, and the identity's display that the
// coordinator verified, "" when it holds none.
type Got struct {
	Code     string
	Provider string
	Identity string
}

// Use is what the caller does with the code while the browser's request stays open. Its ctx ends with
// [loopback.ErrSecondRequest] as its cause when a second code comes, and the browser is told only that the sign-in did
// not finish when it fails.
type Use func(ctx context.Context, got Got) error

// Run runs 1 hand-off: it opens the browser at [URL] and calls use with what the first callback carried, holding the
// browser's request open until use returns. A callback that [loopback.HandoffRoute] does not read gets 400 and never
// reaches use. A second callback that is no repeat ends the run with [loopback.ErrSecondRequest], and no browser finishing
// within the wait with [ErrHandoffTimeout].
func Run(ctx context.Context, in Input, use Use) error {
	if err := check(in); err != nil {
		return err
	}
	state, err := loopback.NewState()
	if err != nil {
		return err
	}
	wait := in.Wait
	if wait == 0 {
		wait = DefaultWait
	}
	ctx, stop := context.WithTimeoutCause(ctx, wait, ErrHandoffTimeout)
	defer stop()
	l, err := loopback.Listen(ctx, loopback.HandoffRoute(state))
	if err != nil {
		return err
	}
	defer l.Close()
	u, err := URL(in, l.Port(), state)
	if err != nil {
		return err
	}
	if err := in.Open(ctx, u); err != nil {
		return err
	}
	_, _, err = loopback.Hold(ctx, l, func(uctx context.Context, first *loopback.Request) (loopback.Answer, error) {
		f := first.Fields()
		if err := use(uctx, Got{Code: f.Value, Provider: f.Provider, Identity: f.Identity}); err != nil {
			return loopback.Page(http.StatusOK, failedPage), err
		}
		return loopback.Page(http.StatusOK, donePage), nil
	})
	return err
}

// The apps that open the hand-off page in a browser session of their own ([AppURL]). Both take the code back from the
// session's completion at tlmaccess://signin/callback, so no port or state is in their query.
const (
	ClientMac    = "mac"
	ClientIPhone = "iphone"
)

// URL is the address of the console's hand-off page that a run opens, with its query in this order:
// CONSOLE/signin/app?client=cli&purpose=P&code_challenge=C&port=N&state=S, and &tenant=T&run=R for an add. It wraps
// [ErrInput] for an in that [Run] refuses, and for a port outside 1 to 65535.
func URL(in Input, port int, state string) (string, error) {
	if err := check(in); err != nil {
		return "", err
	}
	if port < 1 || port > 65535 || !readauth.ValidChallenge(state) {
		return "", fmt.Errorf("%w: the listener's port or state is not one that a callback can carry", ErrInput)
	}
	return address(in, "cli", "&port="+strconv.Itoa(port)+"&state="+state), nil
}

// AppURL is the address of the console's hand-off page for the app client, [ClientMac] or [ClientIPhone]:
// CONSOLE/signin/app?client=A&purpose=P&code_challenge=C, and &tenant=T&run=R for an add. It wraps [ErrInput] for another
// client and for an in that [URL] refuses for any reason but the opener.
func AppURL(in Input, client string) (string, error) {
	if client != ClientMac && client != ClientIPhone {
		return "", fmt.Errorf("%w: the client is neither the Mac app nor the iPhone app", ErrInput)
	}
	if err := checkQuery(in); err != nil {
		return "", err
	}
	return address(in, client, ""), nil
}

func address(in Input, client, loopback string) string {
	u := in.Console + "/signin/app?client=" + client + "&purpose=" + in.Purpose + "&code_challenge=" + in.Challenge + loopback
	if in.Purpose == PurposeAdd {
		u += "&tenant=" + in.Tenant + "&run=" + url.QueryEscape(in.Run)
	}
	return u
}

// check is [checkQuery] and an opener, and refuses a join because the CLI joins a device by invite and never by
// sign-in, each refusal with [ErrInput].
func check(in Input) error {
	if err := checkQuery(in); err != nil {
		return err
	}
	switch {
	case in.Purpose == PurposeJoin:
		return fmt.Errorf("%w: the CLI joins a device by invite, and a sign-in join runs only in the app", ErrInput)
	case in.Open == nil:
		return fmt.Errorf("%w: there is no way to open the browser", ErrInput)
	}
	return nil
}

// checkQuery refuses with [ErrInput] an in that names no console origin in its 1 spelling, an unknown purpose, a run or
// tenant that does not fit the purpose, or a challenge outside the challenge grammar. The tenant is held to its grammar
// because it is written into the query unescaped.
func checkQuery(in Input) error {
	add := in.Purpose == PurposeAdd
	switch {
	case policydoc.ValidConsoleURL(in.Console) != nil:
		return fmt.Errorf("%w: the Console's address is not an https origin", ErrInput)
	case in.Purpose != PurposeSignUp && in.Purpose != PurposeJoin && !add:
		return fmt.Errorf("%w: it is for none of a sign-up, a join and an add", ErrInput)
	case add != (in.Run != ""):
		return fmt.Errorf("%w: an add names its run, and a sign-up or a join names none", ErrInput)
	case add != (in.Tenant != "") || add && !names.ValidTenant(in.Tenant):
		return fmt.Errorf("%w: an add names the tenant that started it, and a sign-up or a join names none", ErrInput)
	case !readauth.ValidChallenge(in.Challenge):
		return fmt.Errorf("%w: the PKCE challenge is not an S256 challenge", ErrInput)
	}
	return nil
}
