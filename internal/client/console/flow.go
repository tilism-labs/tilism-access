package console

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// DefaultWait is how long the device listens after step 1, which is the life of the console's challenge.
const DefaultWait = 300 * time.Second

// DefaultHoldWait is how long the 2nd hold of the owner lock waits for another command that holds it. The app's own commands
// take the lock for moments, so a short wait keeps a poll from ending the run at the touch.
const DefaultHoldWait = 10 * time.Second

// maxTries is how many codes may differ before the sign-in ends.
const maxTries = 3

// The ends of a sign-in that gave no browser a token. None of them names the state, the challenge, the code or a token.
var (
	ErrNoConsole = errors.New("console: your account names no Console, because the policy that this device follows has no console_url, so there is none to sign in to")
	ErrRefused   = errors.New("console: the Console refused the browser, so the sign-in ended and nothing was signed")
	// ErrTwoBrowsers is a second request with the state before the token. Any token that was made is discarded.
	ErrTwoBrowsers = errors.New("console: 2 browsers asked for the same sign-in, so it ended and nothing was given to either")
	ErrCodesDiffer = errors.New("console: the codes didn't match 3 times, so the sign-in ended and nothing was signed")
	// ErrMoved is a verified head before the touch whose console_url is not the one opened at step 1.
	ErrMoved    = errors.New("console: the Console moved during the sign-in, so nothing was signed. Run it again to sign in to the Console that your policy names now")
	ErrDeclined = errors.New("console: you didn't confirm the Console, so nothing was signed")
	ErrTimeout  = errors.New("console: no browser finished the sign-in in time, so it ended and nothing was signed")
	// ErrCancelled is the end of the caller's ctx before a browser had its token, from the app closing stdin, SIGTERM or the
	// owner's Ctrl-C. The listener is closed and no browser is given a token.
	ErrCancelled = errors.New("console: the sign-in was cancelled before your browser had its token, so nothing was given to it")
)

// errBadToken is a token that is not in the travel form's alphabet, which would not survive the address of the redirect. It
// names no byte of the token.
var errBadToken = errors.New("console: the token that was signed is not 2 parts of URL-safe base64, so it was not given to the browser")

// Holder takes the owner lock, waiting at most wait for another command's hold and not at all when wait is 0, and reads the
// owner state under it. A lock still held then is [localstate.ErrBusy], and a ctx that ends first is its cause. [Flow.Run]
// never holds it while it waits for the browser, the owner or the code.
type Holder func(ctx context.Context, wait time.Duration) (Held, error)

// Held is the owner state of 1 hold of the owner lock. A run calls its other methods only before Release.
type Held interface {
	// Head reads the policy head that this device verified and follows. [Flow.Run] reads it at step 1, and again before
	// the touch, to see that the console did not move.
	Head(ctx context.Context) (policydoc.Doc, error)
	Account() keys.Account
	// Pins is the origin that this device pinned, which Pin saves only under the hold that signed.
	Pins
	Asking(what string) string
	Sign(ctx context.Context, in TokenInput) (string, error)
	Release()
}

type Opener = loopback.Opener

// TokenInput is what a console token is made for. The signing key must be among the admin keys of the head read before the
// touch, the account's tenant and coordination service are the token's `aud`, and the console's origin that the device
// opened is its `site`.
type TokenInput struct {
	Head    policydoc.Doc
	Account keys.Account
	Chal    string
	Site    string
	Path    string
}

// TokenMaker signs the console claims object for in with an admin key and returns the token in its travel form. An error
// ends the sign-in, and nothing is given to the browser.
type TokenMaker func(ctx context.Context, in TokenInput) (string, error)

type Again int

const (
	AskFirst Again = iota
	// AskAfterTypo follows a line that is no code, which counted for nothing.
	AskAfterTypo
	// AskAfterMismatch follows a code that differs from the challenge's, which counted 1 try.
	AskAfterMismatch
)

// CodeAsk is a question for the code: why it is asked, how many codes may still differ before the sign-in ends (3 at first,
// down to 1), what the touch after a matching code signs, and when the device stops listening.
type CodeAsk struct {
	Again     Again
	TriesLeft int
	Purpose   Purpose
	Until     time.Time
}

// Purpose is what the touch is for, which the owner sees before it: 1 browser signed in to the console at Site, for the tenant
// and coordination service of the token's `aud`, opening Path, with a token that lasts Life.
type Purpose struct {
	Site    string
	Tenant  string
	Service string
	Path    string
	Life    time.Duration
}

// Prompter is the owner's side of the sign-in, in the order that [Flow.Run] calls it. Each method that takes a ctx returns
// once ctx is done, with its error, because [Flow.Run] ends a sign-in by ending ctx.
type Prompter interface {
	// NewConsole asks, before the browser opens, whether to sign in to site, which is not pinned. True is a yes.
	NewConsole(ctx context.Context, pinned, site string) (bool, error)
	Opened(site string, until time.Time)
	// Code returns the line that the owner typed, without its line ending. It never shows a code.
	Code(ctx context.Context, ask CodeAsk) ([]byte, error)
	Touch(p Purpose, asking func(what string) string)
	Signed(p Purpose, until time.Time)
}

// Flow is the console sign-in of 1 device, and every field but Wait, FirstWait and HoldWait is required. Wait is how long
// after step 1 the device listens, [DefaultWait] when 0, and FirstWait and HoldWait are how long step 1's and the 2nd hold
// wait for the owner lock, [keys.DefaultLockWait] and [DefaultHoldWait] when 0.
type Flow struct {
	Hold      Holder
	Open      Opener
	Prompt    Prompter
	Wait      time.Duration
	FirstWait time.Duration
	HoldWait  time.Duration
}

// Result is what a sign-in says at its end, whatever the end. Site is "" when the run ended before step 1 read it from the
// verified head, and AnotherBrowser is true when a request with the state that is no repeat came after the token, so another
// browser may hold a console session too.
type Result struct {
	Site           string
	Path           string
	AnotherBrowser bool
}

// Run signs 1 browser in to the console that the verified head names, opening path, or [DefaultPath] when path is "". An origin that is not
// pinned is asked about before the browser opens, and it is pinned only after the browser was answered with the token. When ctx ends before
// the token, Run returns [ErrCancelled], and after it, nil.
func (f Flow) Run(ctx context.Context, path string) (Result, error) {
	if path == "" {
		path = DefaultPath
	}
	res := Result{Path: path}
	if err := CheckPath(path); err != nil {
		return res, err
	}
	ctx, cancel := runContext(ctx)
	defer cancel()
	at, err := f.start(ctx)
	res.Site = at.site
	if err != nil {
		return res, endOf(ctx, err)
	}
	site := at.site
	if err := f.confirmSite(ctx, at.pinned, site); err != nil {
		return res, endOf(ctx, err)
	}
	state, err := loopback.NewState()
	if err != nil {
		return res, err
	}
	wait := f.Wait
	if wait == 0 {
		wait = DefaultWait
	}
	until := time.Now().Add(wait)
	ctx, stop := context.WithDeadlineCause(ctx, until, ErrTimeout)
	defer stop()
	l, err := loopback.Listen(ctx, loopback.ConsoleRoute(state))
	if err != nil {
		return res, err
	}
	defer l.Close()
	if err := f.Open(ctx, site+"/signin/device?port="+strconv.Itoa(l.Port())+"&state="+state); err != nil {
		return res, endOf(ctx, err)
	}
	f.Prompt.Opened(site, until)
	s := signIn{f: f, l: l, until: until, account: at.account,
		p: Purpose{Site: site, Tenant: at.account.Tenant, Service: at.account.URL, Path: path, Life: readauth.Life}}
	signed, err := s.toToken(ctx)
	if err != nil {
		return res, err
	}
	f.Prompt.Signed(s.p, until)
	res.AnotherBrowser, err = s.afterToken(ctx, signed)
	return res, err
}

// firstWait is [Flow.FirstWait], or [keys.DefaultLockWait] when that is 0, so step 1 waits out another command's hold of
// the owner lock as every command does.
func (f Flow) firstWait() time.Duration {
	if f.FirstWait == 0 {
		return keys.DefaultLockWait
	}
	return f.FirstWait
}

func (f Flow) holdWait() time.Duration {
	if f.HoldWait == 0 {
		return DefaultHoldWait
	}
	return f.HoldWait
}

type opening struct {
	site, pinned string
	account      keys.Account
}

// start is step 1's reads, under 1 hold of the owner lock that ends before Run asks anything.
func (f Flow) start(ctx context.Context) (opening, error) {
	h, err := f.Hold(ctx, f.firstWait())
	if err != nil {
		return opening{}, err
	}
	defer h.Release()
	site, err := console(ctx, h)
	if err != nil {
		return opening{}, err
	}
	pinned, err := h.Pinned()
	return opening{site: site, pinned: pinned, account: h.Account()}, err
}

// runContext is ctx with an end of its own, whose cause is [ErrCancelled] once ctx ends, so that every end of a run that its
// deadline did not make reads as a cancel.
func runContext(ctx context.Context) (context.Context, func()) {
	run, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { cancel(ErrCancelled) })
	return run, func() {
		stop()
		cancel(nil)
	}
}

// endOf is err, or ctx's cause once ctx has ended, such as [ErrTimeout] or [ErrCancelled].
func endOf(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

func console(ctx context.Context, h Held) (string, error) {
	head, err := h.Head(ctx)
	if err != nil {
		return "", err
	}
	return Origin(head)
}

// Origin is the origin of the console that head, a verified head, names, or [ErrNoConsole]. Every command reads the
// console's origin only here, and an origin that is not a console_url is refused, so nothing opens an origin that can't be
// pinned.
func Origin(head policydoc.Doc) (string, error) {
	site := head.Services.ConsoleURL
	if site == "" {
		return "", ErrNoConsole
	}
	if err := keys.CheckConsoleSite(site); err != nil {
		return "", fmt.Errorf("console: the console_url of your policy: %w", err)
	}
	return site, nil
}

// confirmSite asks the owner to confirm site when it is not the pinned origin, and a no is [ErrDeclined].
func (f Flow) confirmSite(ctx context.Context, pinned, site string) error {
	if pinned == site {
		return nil
	}
	yes, err := f.Prompt.NewConsole(ctx, pinned, site)
	if err != nil {
		return err
	}
	if !yes {
		return ErrDeclined
	}
	return nil
}

type signIn struct {
	f       Flow
	l       *loopback.Listener
	p       Purpose
	account keys.Account
	until   time.Time
}

type signature struct {
	token string
	held  Held
	err   error
}

func (g signature) discard() {
	if g.held != nil {
		g.held.Release()
	}
}

type signedIn struct {
	held  Held
	first *loopback.Request
	gave  loopback.Answer
}

// errNotAChallenge is a first request whose challenge [loopback.ParseChallenge] can't read. It keeps a challenge that is not
// the browser's from ever being signed.
var errNotAChallenge = errors.New("console: the browser's challenge is not one that the Console makes, so nothing was signed")

// toToken is step 3 up to and including the answer of step 4, run by [loopback.Hold]: a repeat of the request that it acts on
// gets that request's answer, and a second request is [ErrTwoBrowsers]. ctx ends at the deadline with [ErrTimeout] as its
// cause.
func (s signIn) toToken(ctx context.Context) (signedIn, error) {
	var g signature
	first, gave, err := loopback.Hold(ctx, s.l, func(actx context.Context, first *loopback.Request) (loopback.Answer, error) {
		f := first.Fields()
		if f.Refused {
			return loopback.Ended, ErrRefused
		}
		chal, ok := loopback.ParseChallenge(f.Value)
		if !ok {
			return loopback.Ended, errNotAChallenge
		}
		g = s.approve(actx, chal)
		if err := endOf(ctx, g.err); err != nil {
			return loopback.Ended, err
		}
		return loopback.Redirect(s.p.Site + "/signin/device/done#" + g.token), nil
	})
	if errors.Is(err, loopback.ErrSecondRequest) {
		err = ErrTwoBrowsers
	}
	if err != nil {
		g.discard()
		return signedIn{}, err
	}
	return signedIn{held: g.held, first: first, gave: gave}, nil
}

// afterToken pins the origin under the hold that signed, ends that hold, and listens until ctx ends. A repeat of the acted-on
// request gets the same redirect, any other request with the state gets 400 and makes another true, and the end of ctx is a
// nil error.
func (s signIn) afterToken(ctx context.Context, in signedIn) (another bool, err error) {
	h := in.held
	pinned, err := h.Pinned()
	if err == nil && pinned != s.p.Site {
		err = h.Pin(s.p.Site)
	}
	h.Release()
	if err != nil {
		return false, fmt.Errorf("console: your browser was signed in, but this device could not record the Console that it signed in to, so the next sign-in asks about it again: %w", err)
	}
	for {
		select {
		case late := <-s.l.Requests():
			if late.Repeats(in.first) {
				late.Answer(in.gave)
				continue
			}
			late.Answer(loopback.Ended)
			another = true
		case <-ctx.Done():
			return another, nil
		}
	}
}

// approve takes the code with no hold of the owner lock, then under the second hold reads the head again, shows the [Purpose]
// and gets the token for chal. It checks ctx after each code and before the touch, so an answer that comes after the end
// signs nothing.
func (s signIn) approve(ctx context.Context, chal [loopback.ChallengeSize]byte) signature {
	if err := s.checkCode(ctx, chal); err != nil {
		return signature{err: err}
	}
	h, err := s.f.Hold(ctx, s.f.holdWait())
	if err != nil {
		return signature{err: err}
	}
	token, err := s.sign(ctx, h, chal)
	if err != nil {
		h.Release()
		return signature{err: err}
	}
	return signature{token: token, held: h}
}

// sign reads the head again, which must name the console that step 1 opened, and signs the token for chal.
func (s signIn) sign(ctx context.Context, h Held, chal [loopback.ChallengeSize]byte) (string, error) {
	head, err := h.Head(ctx)
	if err != nil {
		return "", err
	}
	if head.Services.ConsoleURL != s.p.Site {
		return "", ErrMoved
	}
	if ctx.Err() != nil {
		return "", context.Cause(ctx)
	}
	s.f.Prompt.Touch(s.p, h.Asking)
	token, err := h.Sign(ctx, TokenInput{Head: head, Account: s.account, Chal: base64.RawURLEncoding.EncodeToString(chal[:]), Site: s.p.Site, Path: s.p.Path})
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", context.Cause(ctx)
	}
	if !travelForm(token) {
		return "", errBadToken
	}
	return token, nil
}

// checkCode asks for the code, asks again after a typo without counting it, and returns nil for a code that is chal's. The
// [maxTries]th code that differs is [ErrCodesDiffer], and it never shows chal's code.
func (s signIn) checkCode(ctx context.Context, chal [loopback.ChallengeSize]byte) error {
	want := codeOf(chal)
	ask := CodeAsk{Again: AskFirst, TriesLeft: maxTries, Purpose: s.p, Until: s.until}
	for {
		line, err := s.f.Prompt.Code(ctx, ask)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		typed, err := agentdoc.ReadCode(line)
		switch {
		case errors.Is(err, agentdoc.ErrTypo):
			ask.Again = AskAfterTypo
		case sameCode(typed, want):
			return nil
		default:
			ask.TriesLeft--
			if ask.TriesLeft == 0 {
				return ErrCodesDiffer
			}
			ask.Again = AskAfterMismatch
		}
	}
}

// travelForm reports whether token is 2 non-empty parts of URL-safe base64 joined by 1 ".", so that it goes in the fragment of
// the redirect as it is and splits no header.
func travelForm(token string) bool {
	d, sig, ok := strings.Cut(token, ".")
	return ok && d != "" && sig != "" && urlSafe(d) && urlSafe(sig)
}

func urlSafe(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}
