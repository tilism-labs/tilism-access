package keys

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// maxSignIns is how many sign-ins 1 run of the sign-up starts at most, so that a coordination service that keeps losing its
// answers can't hold the owner and mode locks for long.
const maxSignIns = 3

// codeLife is the life of a sign-up code, which this device measures from the code's arrival on its own clock.
const codeLife = 60 * time.Second

var (
	errSignUpNoTerminal    = errors.New("tilism init owner --service signs up in your browser and asks you to confirm the service, which needs a terminal. Run it in one")
	errSignUpNotConfirmed  = errors.New("not confirmed, so nothing was made. Copy the line again from your Console's sign-up page")
	errSignUpDeclined      = errors.New("you didn't sign in again, so no account was recorded. Run tilism init owner again with the same flags, and it uses the same keys")
	errSignUpTries         = fmt.Errorf("%d sign-ins didn't make your account, so Tilism Access stopped. Run tilism init owner again with the same flags later, and it uses the same keys", maxSignIns)
	errSignUpTwoBrowsers   = errors.New("2 browsers sent a sign-in code for this sign-up, so it ended and no account was recorded. Run tilism init owner again with the same flags, and it uses the same keys")
	errSignUpLimited       = errors.New("your coordination service is limiting sign-ups from your network right now, so no account was recorded. Try again later")
	errSignUpUnavailable   = errors.New("your coordination service can't make accounts right now, so no account was recorded. Try again later")
	errSignUpAnchorRefused = errors.New("your coordination service refused this device's keys, which is a bug of Tilism Access, so no account was recorded. Please report it")
	errSignUpNoNet         = errors.New("this build of Tilism Access can't sign up in the browser. Ask your operator for an account token, and run tilism init owner --token-file FILE")
	errSignUpBadAnswer     = errors.New("your coordination service's answer names no account that Tilism Access can record, so nothing was recorded")
	// errSignUpAnswerLost is a SignUp that got no answer, or one that this device could not read and record, so the
	// coordination service may have made the account.
	errSignUpAnswerLost = errors.New("the coordination service's answer to the sign-up was lost, so Tilism Access can't tell whether it made your account. Sign in again with the same identity, and the same keys get the same account")
	errSignUpStartAgain = errors.New("the sign-in code was spent or expired, or no sign-up of this device was waiting for it, so nothing was made. Start the sign-up again")
	errSignUpNotSigned  = errors.New("the signer didn't sign the sign-up, so nothing was sent")
	errSignUpOperator   = errors.New("your coordination service makes accounts through its operator, so nothing was made. Ask your operator for an account token")
	errSignUpRefused    = errors.New("your coordination service refused the sign-up, so no account was recorded")
	errSignUpNoOffer    = errors.New("your coordination service didn't say how it makes accounts, so Tilism Access can't sign up there and nothing was opened")
	errSignUpExisting   = errors.New("the identity already holds an account")
	// errSignUpUnfinished is what use gives the hand-off for every end but a recorded account, so that the browser's page
	// says that the sign-in did not finish.
	errSignUpUnfinished = errors.New("the sign-up did not finish")
)

type signUpKeys struct {
	admin, read, recovery []string
	threshold             int
}

// signUpAnchor uses the key that signs for this device as the 1 admin key, because every admin key signs within the code's
// 60 seconds. It holds the anchor to [anchorChecks], as [AnchorFlags] does.
func signUpAnchor(s State) (signUpKeys, error) {
	i := s.signerIndex()
	if i < 0 || s.Keys[i].Kind == kindRecovery {
		return signUpKeys{}, errNoSigner
	}
	k := signUpKeys{admin: []string{s.Keys[i].Pub}, read: []string{s.ReadKey}, threshold: FirstThreshold}
	for _, key := range s.Keys {
		if key.Kind == kindRecovery {
			k.recovery = append(k.recovery, key.Pub)
		}
	}
	if err := anchorChecks(s, policydoc.Anchor{Keys: k.admin, Threshold: k.threshold}); err != nil {
		return signUpKeys{}, err
	}
	return k, nil
}

// signUpClaims are the bytes that the device key signs for a sign-up at s; `aud` is [readauth.SignUpAudience] of the same s
// that the SignUp call dials, so the claims name the service that the call goes to.
func signUpClaims(s *svc.Service, k signUpKeys, codeHash string) ([]byte, error) {
	aud, err := readauth.SignUpAudience(s)
	if err != nil {
		return nil, err
	}
	return readauth.SignUpPayload(aud, codeHash, k.admin, k.read, k.recovery, k.threshold)
}

type signUpEnd int

const (
	signUpStop signUpEnd = iota
	signUpRecord
	signUpAgain
	signUpOperator
)

// outcome is what 1 answer of SignUp means. err is nil only for a record, and is the end of every other in the app's forms,
// which start no fresh sign-in themselves ([signUpStops]).
type outcome struct {
	end signUpEnd
	err error
	why string
}

// signUpOutcome maps SignUp's answer to an outcome. Only a transport failure, `unauthenticated` and a `resource_exhausted`
// more than [codeLife] after the code start a fresh sign-in, and no answer sends the request again.
func signUpOutcome(resp *ownerv1.SignUpResponse, failure machine.SignUpFailure, err error, codeAge time.Duration) outcome {
	switch {
	case failure == machine.SignUpAnswered && resp.Validate() != nil:
		return outcome{end: signUpStop, err: errSignUpBadAnswer}
	case failure == machine.SignUpAnswered && resp.GetTenant() != "":
		return outcome{end: signUpRecord}
	case failure == machine.SignUpAnswered:
		return outcome{end: signUpStop, err: existingAccount{created: time.Unix(int64(resp.GetExistingCreatedAt()), 0)}} //nolint:gosec // G115: Validate holds it under 2^53
	case failure == machine.SignUpTransport:
		return outcome{end: signUpAgain, err: errSignUpAnswerLost, why: "The coordination service's answer to the sign-up was lost, so Tilism Access can't tell whether it made your account. Signing in again with the same keys finds out, and makes no second account."}
	case failure == machine.SignUpUnauthenticated:
		return outcome{end: signUpAgain, err: errSignUpStartAgain, why: "Your coordination service didn't accept the sign-in code, which may have expired. Signing in again gets a new one."}
	case failure == machine.SignUpExhausted && codeAge > codeLife:
		return outcome{end: signUpAgain, err: errSignUpStartAgain, why: "The sign-in code expired before your coordination service took it. Signing in again gets a new one."}
	case failure == machine.SignUpExhausted:
		return outcome{end: signUpStop, err: errSignUpLimited}
	case failure == machine.SignUpUnavailable:
		return outcome{end: signUpStop, err: errSignUpUnavailable}
	case failure == machine.SignUpInvalid:
		return outcome{end: signUpStop, err: errSignUpAnchorRefused}
	case failure == machine.SignUpUnimplemented:
		return outcome{end: signUpOperator, err: errSignUpOperator}
	}
	return outcome{end: signUpStop, err: fmt.Errorf("the sign-up failed, and no account was recorded: %w", errors.Join(errSignUpRefused, err))}
}

// signUpOfferEnd is nil for a service that makes accounts by a sign-in, [errSignUpOperator] for one whose operator makes them,
// and [errSignUpNoOffer] for every other answer, including an unknown offer. The switch holds the rule itself for a caller
// whose response has not passed Validate.
func signUpOfferEnd(resp *ownerv1.GetSignUpResponse, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", errSignUpNoOffer, err)
	}
	switch resp.GetOffer() {
	case ownerv1.SignUpOffer_SIGN_UP_OFFER_SIGN_IN:
		return nil
	case ownerv1.SignUpOffer_SIGN_UP_OFFER_OPERATOR:
		return errSignUpOperator
	case ownerv1.SignUpOffer_SIGN_UP_OFFER_UNSPECIFIED:
		return errSignUpNoOffer
	}
	return errSignUpNoOffer
}

func askSignUpOffer(ctx context.Context, in machine.SetupInput, service *svc.Service) error {
	if in.Net.Offer == nil {
		return errSignUpNoNet
	}
	resp, err := in.Net.Offer(ctx, service)
	return signUpOfferEnd(resp, err)
}

// existingAccount is a sign-up whose identity already holds an account made at created. Its line says that the way back for
// an owner who made it is a recovery from the recovery key's file and never a join.
type existingAccount struct{ created time.Time }

func (e existingAccount) Error() string {
	return fmt.Sprintf("the account that you signed in with already holds a Tilism Access account, made %s. "+
		"If you didn't make that account, your sign-in with that account is compromised, so secure it with its provider and sign up with another. "+
		"If you made it and still have one of its devices, add this device from that one. "+
		"If you made it and have lost every device, recover it with tilism init --recover and your recovery key's file", e.created.Local().Format("2 January 2006 at 15:04 MST"))
}

func (existingAccount) Is(target error) bool { return target == errSignUpExisting }

// confirmSignUp asks the owner to confirm the service and the console before any key is made or anything is written.
// Nothing in a refusal repeats a flag.
func (a Admin) confirmSignUp(in *bufio.Reader, f machine.SignUpFlags) (*svc.Service, error) {
	if !a.Terminal {
		return nil, errSignUpNoTerminal
	}
	s, err := signUpService(f)
	if err != nil {
		return nil, err
	}
	a.say(a.Err, "This makes your Tilism Access account at this coordination service:\n  service %s\n  pin     %s\n  console %s\n", s.URL(), s.Pin().String(), f.Console)
	yes, err := a.Confirm(in, "Is that where you signed up?")
	switch {
	case err != nil:
		return nil, err
	case !yes:
		return nil, errSignUpNotConfirmed
	}
	return s, nil
}

// refusesSignUp is checked before any key or browser: a published device, or one that records an account at another
// service or pin, is [errAccountSet], and one that records an account at this service with another console is
// [errConsoleSet].
func (s State) refusesSignUp(service *svc.Service, console string) error {
	switch {
	case s.Published, s.Tenant != "" && (s.CoordinatorURL != service.URL() || s.CoordinatorPin != service.Pin().String()):
		return errAccountSet
	case s.Tenant != "" && s.ConsoleURL != console:
		return errConsoleSet
	}
	return nil
}

// signUp is the sign-up step of [Admin.OwnerSetup]. A fresh sign-in starts only after the owner's yes, at most [maxSignIns]
// in all, and the caller holds the owner lock and its caller the mode lock.
func (a Admin) signUp(ctx context.Context, in machine.SetupInput, input *bufio.Reader, service *svc.Service) error {
	s, err := Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	if in.Net.HandOff == nil || in.Net.Call == nil {
		return errSignUpNoNet
	}
	switch err := askSignUpOffer(ctx, in, service); {
	case errors.Is(err, errSignUpOperator):
		return a.operatorMakesAccounts(in.Paths.Owner)
	case err != nil:
		return err
	}
	anchor, err := signUpAnchor(s)
	if err != nil {
		return err
	}
	for n := 1; ; n++ {
		o := a.signIn(ctx, in, s, anchor, service)
		switch o.end {
		case signUpRecord:
			a.say(a.Out, "Your Tilism Access account is made, and this device is its owner. Next, run tilism publish to publish its first policy.\n")
			return nil
		case signUpOperator:
			return a.operatorMakesAccounts(in.Paths.Owner)
		case signUpStop:
			return o.err
		case signUpAgain:
		}
		if n == maxSignIns {
			return errSignUpTries
		}
		a.say(a.Err, "%s\n", o.why)
		switch yes, err := a.Confirm(input, "Sign in again in your browser?"); {
		case err != nil:
			return err
		case !yes:
			return errSignUpDeclined
		}
	}
}

func (a Admin) operatorMakesAccounts(dir string) error {
	a.say(a.Err, "Your coordination service makes accounts through its operator, so there is no sign-in to open.\n")
	return a.waitForToken(dir)
}

func (a Admin) signIn(ctx context.Context, in machine.SetupInput, s State, anchor signUpKeys, service *svc.Service) outcome {
	verifier, err := readauth.NewVerifier()
	if err != nil {
		return outcome{end: signUpStop, err: err}
	}
	challenge, err := readauth.S256(verifier)
	if err != nil {
		return outcome{end: signUpStop, err: err}
	}
	var o outcome
	err = in.Net.HandOff(ctx, in.SignUp.Console, challenge,
		func(ctx context.Context, got machine.SignUpCode) error {
			o = a.useCode(ctx, in, s, anchor, service, verifier, got)
			if o.end == signUpRecord {
				return nil
			}
			return errSignUpUnfinished
		})
	switch {
	case err == nil, errors.Is(err, errSignUpUnfinished):
		return o
	case errors.Is(err, machine.ErrSecondCode):
		return outcome{end: signUpStop, err: errSignUpTwoBrowsers}
	}
	return outcome{end: signUpStop, err: err}
}

// useCode shows the verified identity and what the touch signs before anything is signed. The code's age is measured from
// its arrival here, on this device's clock.
func (a Admin) useCode(ctx context.Context, in machine.SetupInput, s State, anchor signUpKeys, service *svc.Service, verifier string, got machine.SignUpCode) outcome {
	arrived := a.Now()
	a.say(a.Err, "%s\n%s\n", identityLine(got), signUpPreview(s, service, in.SignUp.Console))
	run := signUpRun{service: service, console: in.SignUp.Console, verifier: verifier}
	return a.finishSignUp(ctx, in, run, a.deviceKeySigns(s, anchor), got.Code, arrived)
}

type signUpRun struct {
	service  *svc.Service
	console  string
	verifier string
}

// claimSigner's open opens 1 gate for each admin key of the anchor, in the order of the request's signatures. spent runs
// after the signatures and before SignUp, so that a no in the signer's window costs no sign-in and a code is sent at most
// once. spent is nil for the terminal's run.
type claimSigner struct {
	anchor signUpKeys
	open   func(ctx context.Context) ([]*gate.Gate, error)
	asking string
	spent  func() error
}

func (a Admin) deviceKeySigns(s State, anchor signUpKeys) claimSigner {
	return claimSigner{
		anchor: anchor,
		open: func(ctx context.Context) ([]*gate.Gate, error) {
			g, err := a.SigningGate(ctx, s)
			return []*gate.Gate{g}, err
		},
		asking: s.Asking("Signing your new account."),
	}
}

// signClaims has each of gates sign claims in the sign-up's namespace, and returns the signatures in their order. A gate
// that doesn't sign is [errSignUpNotSigned].
func signClaims(gates []*gate.Gate, claims []byte) ([][]byte, error) {
	sigs := make([][]byte, 0, len(gates))
	for _, g := range gates {
		if err := g.Register(readauth.SignUpNamespace, claims); err != nil {
			return nil, err
		}
		sig, err := sshsig.Sign(g, readauth.SignUpNamespace, claims)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errSignUpNotSigned, err)
		}
		sigs = append(sigs, sig)
	}
	return sigs, nil
}

// finishSignUp signs the claims, spends the run and calls SignUp once with no token. A key that doesn't sign is
// [errSignUpNotSigned], and an answer that can't be recorded is [errSignUpAnswerLost], because the coordination service may
// have made the account.
func (a Admin) finishSignUp(ctx context.Context, in machine.SetupInput, run signUpRun, signer claimSigner, code string, codeAt time.Time) outcome {
	stop := func(err error) outcome { return outcome{end: signUpStop, err: err} }
	codeHash, err := readauth.SignUpCodeHash(code)
	if err != nil {
		return stop(err)
	}
	anchor := signer.anchor
	claims, err := signUpClaims(run.service, anchor, codeHash)
	if err != nil {
		return stop(err)
	}
	gates, err := signer.open(ctx)
	if err != nil {
		return stop(err)
	}
	if len(gates) != len(anchor.admin) {
		return stop(errSignerNotAnchored)
	}
	a.say(a.Err, "%s\n", signer.asking)
	sigs, err := signClaims(gates, claims)
	if err != nil {
		return stop(err)
	}
	if signer.spent != nil {
		if err := signer.spent(); err != nil {
			return stop(err)
		}
	}
	req := &ownerv1.SignUpRequest{
		Code: code, CodeVerifier: run.verifier, AdminKeys: anchor.admin, Threshold: uint32(anchor.threshold), //nolint:gosec // G115: FirstThreshold
		ReadKeys: anchor.read, RecoveryKeys: anchor.recovery, Sigs: sigs,
	}
	resp, failure, err := in.Net.Call(ctx, run.service, req)
	if ctx.Err() != nil {
		return stop(fmt.Errorf("%w: %w", errSignUpAnswerLost, context.Cause(ctx)))
	}
	o := signUpOutcome(resp, failure, err, a.Now().Sub(codeAt))
	if o.end != signUpRecord {
		return o
	}
	acct, err := AccountOf(resp.GetTenant(), run.service.URL(), run.service.Pin().String())
	if err != nil {
		return stop(errSignUpBadAnswer)
	}
	if err := recordAccount(in.Paths.Owner, accountToken{Account: acct, Console: run.console}); err != nil {
		return stop(fmt.Errorf("%w: %w", errSignUpAnswerLost, err))
	}
	return o
}

// identityLine is shown before the touch, because the claims don't hold the identity. The hand-off's route held the
// display to printable ASCII, so no control byte reaches the terminal.
func identityLine(got machine.SignUpCode) string {
	provider := providerNames[got.Provider]
	if got.Identity == "" {
		return "Your coordination service says that you signed in with " + provider + "."
	}
	return "Your coordination service says that you signed in as " + got.Identity + " at " + provider + "."
}

var providerNames = map[string]string{"apple": "Apple", "github": "GitHub", "google": "Google", "passkey": "a passkey"}

func signUpPreview(s State, service *svc.Service, console string) string {
	var signs string
	var recovery []string
	if i := s.signerIndex(); i >= 0 {
		signs = s.Keys[i].Label
	}
	for _, k := range s.Keys {
		if k.Kind == kindRecovery {
			recovery = append(recovery, k.Label)
		}
	}
	return fmt.Sprintf("Create a Tilism Access account at the coordination service %s (pin %s), with its Console at %s. "+
		"This device's key %s signs for it, and your recovery keys %s are added with it. "+
		"The sign-in you just finished in your browser is the account's first way to sign in.",
		service.URL(), service.Pin().String(), console, signs, strings.Join(recovery, " and "))
}
