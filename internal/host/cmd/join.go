//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/cpace"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	maxCodes = 5
	codeLife = 900 * time.Second
	// askMargin is how long before the code's end root's question closes, so that message 3 reaches the coordinator while
	// the record lives.
	askMargin   = 60 * time.Second
	pendingLife = 7 * 24 * time.Hour
	// releaseWait is how long a join that ends waits for the state lock to take its message 1 out of the outbox: as long as
	// sync waits out an apply run.
	releaseWait   = 30 * time.Second
	secretSize    = 5
	maxAnswerLine = 256
	codeOutMode   = 0o600
	// joinRunTimeout is a confined join's RuntimeMaxSec and its parent's wait, in the place of [RunTimeout]: its codes' 900 s
	// each and a margin.
	joinRunTimeout = maxCodes*codeLife + 5*time.Minute
)

var (
	errJoinNoTerminal = errors.New("nobody could read this join's code: run it from a terminal, or with --code-out FILE")
	// errJoinNoExpect is a join with no terminal and no account check, whose answer nobody would confirm: anyone who saw the
	// code could join the server to their own account.
	errJoinNoExpect     = errors.New("a join with no terminal needs the owner's account check, so that only the owner's account can join: add --expect-account XXXX-XXXX-XXXX-XXXX, which tilism host install-command prints")
	errJoinExpectForm   = errors.New("--expect-account takes the account check as the owner's Tilism Access app shows it, 4 groups of 4 characters joined by hyphens, such as 9K3K-9CYS-05KH-GE7Z")
	errJoinCoordinator  = errors.New("a join needs the coordinator to register with: --coordinator URL --pin PIN")
	errJoinEnrolled     = errors.New("this server is enrolled and keeps its enrolment; reinstall it to move it to another account")
	errJoinApplied      = errors.New("this server has applied a grants document and keeps its enrolment; reinstall it to move it to another account")
	errJoinReplaced     = errors.New("a later tlmaccess-apply join replaced this one")
	errJoinUnregistered = errors.New("the coordination service did not register this server's code; check the network and run the join again")
	errJoinClosed       = errors.New("the terminal closed, so the join ended with nothing kept")
	// errJoinCodeStdout is --code-stdout outside apply's own one-shot unit. Only the confining parent gives it, and anywhere
	// else the code would reach a standard output that may be logged.
	errJoinCodeStdout = errors.New("--code-stdout is for the join that tlmaccess-apply runs in its own one-shot unit; use --code-out FILE")
	errJoinCodes      = fmt.Errorf("%d codes ended without a join; run tlmaccess-apply join again to try again", maxCodes)
	errCodeEnded      = errors.New("the code ended")
	errAskEnded       = errors.New("the code ends within a minute")
)

// joinOptions are join's flags. codeStdout and selfAddrs are the confining parent's to give its child ([prepareJoinShot]),
// which cannot list the offer's addrs, and expect is --expect-account, which [parseJoinFlags] has held to
// [agentdoc.IsAccountCheck].
type joinOptions struct {
	codeOut, coordURL, pin, expect string
	codeStdout                     bool
	selfAddrs                      []string
}

// parseJoinFlags reads join's flags, and is [errUsage] for any other argument and [errJoinExpectForm] for an
// --expect-account that is no account check. Both the confining parent and join read them here, so that the 2 cannot
// disagree on what a join was asked.
func parseJoinFlags(args []string) (joinOptions, error) {
	var o joinOptions
	set := flag.NewFlagSet("join", flag.ContinueOnError)
	set.StringVar(&o.codeOut, "code-out", "", "also write the code to this file, which only root may read")
	set.StringVar(&o.coordURL, "coordinator", "", "the coordinator to register with")
	set.StringVar(&o.pin, "pin", "", "the coordinator's pin")
	expectGiven := false
	set.Func("expect-account", "the owner's account check, which the answer's must be", func(check string) error {
		o.expect, expectGiven = check, true
		return nil
	})
	set.BoolVar(&o.codeStdout, "code-stdout", false, "write each code to standard output, for the confining parent's --code-out")
	set.Func("self-addr", "1 of the offer's addrs, from the confining parent", func(a string) error {
		o.selfAddrs = append(o.selfAddrs, a)
		return nil
	})
	if err := flags(set, args); err != nil {
		return o, err
	}
	if expectGiven && !agentdoc.IsAccountCheck(o.expect) { // an empty value too, which would read as no check
		return o, errJoinExpectForm
	}
	return o, nil
}

func (o joinOptions) args() []string {
	args := []string{"--coordinator", o.coordURL, "--pin", o.pin}
	if o.codeOut != "" {
		args = append(args, "--code-out", o.codeOut)
	}
	if o.expect != "" {
		args = append(args, "--expect-account", o.expect)
	}
	if o.codeStdout {
		args = append(args, "--code-stdout")
	}
	for _, a := range o.selfAddrs {
		args = append(args, "--self-addr", a)
	}
	return args
}

// readers is whether someone can read this join's code and confirm its answer. Without a terminal the code goes to a
// file and root's account check is the only confirmation, so a join with neither is [errJoinNoTerminal] and one with no
// check is [errJoinNoExpect]. The confining parent and join both ask it, so that the 2 cannot disagree on which joins
// may start.
func (o joinOptions) readers(onTerminal bool) error {
	switch {
	case onTerminal:
		return nil
	case o.codeOut == "" && !o.codeStdout:
		return errJoinNoTerminal
	case o.expect == "":
		return errJoinNoExpect
	}
	return nil
}

// Terminal is the controlling terminal of a join. It is never standard input or output, which may be redirected.
type Terminal interface {
	Show(text string) error
	// Ask shows question and reads 1 line that root types after it, without its line end and at most maxAnswerLine bytes of
	// it, discarding whatever root typed before the question. It returns ctx's error when ctx ends first.
	Ask(ctx context.Context, question string) (string, error)
	Close() error
}

type JoinEnv struct {
	Terminal func() (Terminal, bool)
	TTY      func() (*os.File, bool)
	Hostname func() (string, error)
	Addrs    func() ([]netip.Addr, error)
	Wait     func(ctx context.Context) error
}

type joined struct {
	Server string `bundle:"server"`
	Tenant string `bundle:"tenant"`
	V      uint64 `bundle:"v"`
}

// join joins an account from this server, showing up to [maxCodes] codes in turn, and keeps only an answer that passes all
// the server's steps, in state/join.json, before message 3 carries Ta. The code and the account go only to the controlling
// terminal and a root-owned 0600 --code-out file, never to standard output or the log.
func join(ctx context.Context, e Env, args []string) (err error) {
	o, err := parseJoinFlags(args)
	if err != nil {
		return err
	}
	if o.coordURL == "" || o.pin == "" {
		return errJoinCoordinator
	}
	if o.codeStdout && !inApplyOneShot(e) {
		return errJoinCodeStdout
	}
	// The pin is root's word, as an account token's is, so a "ca-sha256:" pin comes with no root: its root is the one that
	// the coordinator's handshake sends, which sync checks when it connects.
	coord, err := svc.FromToken(o.coordURL, o.pin)
	if err != nil {
		return fmt.Errorf("the coordinator: %w", err)
	}
	addrs, err := joinAddrs(e, o.selfAddrs)
	if err != nil {
		return err
	}
	term, ok := e.Join.Terminal()
	if err := o.readers(ok); err != nil {
		return err
	}
	if ok {
		defer func() { _ = term.Close() }()
	} else {
		term = nil
	}
	var codes codeSink
	switch {
	case o.codeStdout:
		codes = stdoutCodes{w: e.Stdout}
	case o.codeOut != "":
		f, ferr := createCodeFile(e, o.codeOut)
		if ferr != nil {
			return ferr
		}
		defer func() { err = errors.Join(err, f.close()) }()
		codes = f
	}
	l, err := e.Layout()
	if err != nil {
		return err
	}
	offer, err := prepareJoin(ctx, e, addrs)
	if err != nil {
		return err
	}
	sp, err := spool.Open(e.Paths.Base, l)
	if err != nil {
		return err
	}
	defer sp.Close()
	j := &joiner{e: e, sp: sp, term: term, codes: codes, coord: coord, offer: offer, expect: o.expect}
	for range maxCodes {
		kept, err := j.code(ctx)
		switch {
		case err != nil:
			return errors.Join(err, j.release(context.WithoutCancel(ctx)))
		case kept != nil:
			return answer(e, &joined{Server: kept.Anchor.Server, Tenant: kept.Anchor.Tenant, V: outputVersion})
		}
	}
	return errors.Join(errJoinCodes, j.release(context.WithoutCancel(ctx)))
}

// inApplyOneShot is whether this process runs in a one-shot unit of apply's, where only the confining parent starts a join
// ([reexec]). Only root can put a process in such a unit, so no caller but root can claim it.
func inApplyOneShot(e Env) bool {
	cgroup, err := e.Cgroup()
	return err == nil && inOneShotUnit(cgroup)
}

// prepareJoin holds the state lock before the first code: it refuses a server that may not join ([host.mayJoin]), makes
// missing keys, takes away the whole state of an earlier join and returns the offer. A join that waits then notices that
// its message 1 is gone and keeps nothing ([joiner.keep]).
func prepareJoin(ctx context.Context, e Env, addrs []string) ([]byte, error) {
	facts, err := e.Facts()
	if err != nil {
		return nil, err
	}
	hostPub, err := sshdHostKey(facts.HostPub)
	if err != nil {
		return nil, err
	}
	judged, err := facts.Enrol(ctx, e.SudoUser)
	if err != nil {
		return nil, err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return nil, err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unlock() }()
	afresh, err := h.mayJoin(ctx)
	if err != nil {
		return nil, err
	}
	key, err := reportKey(e.Paths.Etc, e.Run)
	if err != nil {
		return nil, err
	}
	// A rolled-back host offers no delegate key: the keys that it holds are its old enrolment's, and the tenant is not known
	// before the answer.
	var delegatePub ssh.PublicKey
	var issuer string
	if afresh {
		note(e, "this server is rolled back, so its join offers no delegate key, and tlmaccess-apply new-delegate-key makes one once it has joined")
	} else if delegatePub, issuer, err = h.delegateKey(ctx); err != nil {
		return nil, err
	}
	if err := h.spool.DropJoin(); err != nil {
		return nil, err
	}
	if err := h.store.DropPendingJoin(ctx); err != nil {
		return nil, err
	}
	// Every join offers a pair that no account has seen: a server that is not enrolled may have offered the one it holds to
	// another account in a join that never finished, and a rolled-back one holds its old enrolment's.
	ca, err := h.freshCAPair(ctx)
	if err != nil {
		return nil, err
	}
	en := judged.in(hostanchor.Enrolled{HostPub: hostPub, ReportPub: key.PublicKey(), DelegatePub: delegatePub, EKIssuer: issuer})
	o := hostanchor.Offer{Arch: runtime.GOARCH, OS: runtime.GOOS, Build: e.Build, HostPub: en.HostPub, ReportPub: en.ReportPub,
		DelegatePub: en.DelegatePub, CA: ca.Pair, EKIssuer: en.EKIssuer, InstallUser: en.InstallUser, KRLListing: en.KRLListing,
		RootLogin: en.RootLogin, RootLoginWhy: en.RootLoginWhy}
	if name, err := e.Join.Hostname(); err == nil && names.ValidHost(name) {
		o.Hostname = name
	}
	o.Addrs = addrs
	return hostanchor.EncodeOffer(o)
}

// joinAddrs is the offer's addrs: those that the confining parent gave, held to the offer's rules, and otherwise the global
// addresses of the server's up interfaces. A server whose addresses cannot be read offers none, since addrs only prefills
// the owner's sheet.
func joinAddrs(e Env, given []string) ([]string, error) {
	if len(given) > 0 {
		return given, checkSelfAddrs(given)
	}
	if found, err := e.Join.Addrs(); err == nil {
		return offerAddrs(found), nil
	}
	return nil, nil
}

// mayJoin refuses a join on a server that holds an enrolment, or that has applied or staged a document without one. A
// rolled-back host that has applied and staged nothing may join, and afresh is whether it joins as such a host. A pending
// join alone is no enrolment, so that a later join replaces it.
func (h *host) mayJoin(ctx context.Context) (afresh bool, err error) {
	if rolledBack, err := h.enrolsAfresh(ctx); err != nil || rolledBack {
		return rolledBack && err == nil, err
	}
	switch _, err := h.store.Enrolment(ctx); {
	case err == nil:
		return false, errJoinEnrolled
	case !errors.Is(err, state.ErrNotEnrolled):
		return false, err
	}
	return false, refuseApplied(ctx, h.store)
}

func refuseApplied(ctx context.Context, store *state.Store) error {
	if held, err := store.AppliedOrStaged(ctx); err != nil || !held {
		return err
	}
	return errJoinApplied
}

type joiner struct {
	e      Env
	sp     *spool.Spool
	term   Terminal
	codes  codeSink
	coord  *svc.Service
	offer  []byte
	expect string
	sid    []byte
}

// code shows 1 code and takes its answer. It returns the pending join that it kept, nil when the code ended without one and
// the join goes on to a new code, and an error that ends the join.
func (j *joiner) code(ctx context.Context) (*state.PendingJoin, error) {
	secret, sid := make([]byte, secretSize), make([]byte, wire.JoinSIDSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if _, err := rand.Read(sid); err != nil {
		return nil, err
	}
	ends := j.e.Clock().Add(codeLife)
	run, ya, err := cpace.Start(cpace.Bound{PRS: secret, SID: sid, AD: j.offer})
	if err != nil {
		return nil, err
	}
	if err := j.publish(ctx, wire.JoinOffer{CoordinatorPin: j.coord.Pin().String(), CoordinatorURL: j.coord.URL(), Offer: j.offer, SID: sid, YA: ya}, ends); err != nil {
		return nil, err
	}
	j.say(fmt.Sprintf("Registering this server's code with the coordination service at %s.", j.coord.URL()))
	handle, err := j.handle(ctx, sid, ends)
	if errors.Is(err, errCodeEnded) {
		return nil, errJoinUnregistered
	}
	if err != nil {
		return nil, err
	}
	if err := j.showCode(handle + agentdoc.JoinSecret([secretSize]byte(secret))); err != nil {
		return nil, err
	}
	got, no, err := j.answer(ctx, sid, ends)
	switch {
	case errors.Is(err, errCodeEnded):
		j.say("The code ended before an owner's device answered it.")
		return nil, nil
	case err != nil:
		return nil, err
	}
	var a hostanchor.Answer
	var ta []byte
	if no == nil {
		a, ta, no = j.take(run, got)
	}
	if no == nil {
		no = j.confirm(ctx, a, sid, ends)
	}
	if no != nil {
		return nil, j.refuse(ctx, sid, ends, no)
	}
	kept, err := j.keep(ctx, a, ta, sid, ends)
	if err != nil {
		return nil, err
	}
	j.say(fmt.Sprintf("%s holds this join for 7 days, and joins the account once its owner approves it.", a.Server))
	return &kept, nil
}

// handle waits for the handle that sync writes once the coordinator has registered the code of sid. A handle of another
// code, or one that is not 4 characters of the code's alphabet, is not this code's.
func (j *joiner) handle(ctx context.Context, sid []byte, ends time.Time) (string, error) {
	var handle string
	err := j.poll(ctx, sid, ends, func() (bool, error) {
		h, err := j.sp.JoinHandle()
		ok := err == nil && bytes.Equal(h.SID, sid) && agentdoc.InCodeAlphabet(h.Handle)
		if ok {
			handle = h.Handle
		}
		return ok, nil
	})
	return handle, err
}

// answer waits until ends for the first file that sync delivers for the code of sid, dropping a file of another code. A file
// that is not 1 whole answer file, such as one over [hostanchor.MaxAnswer] bytes, is this code's 1 answer, refused as
// [refusalLimit].
func (j *joiner) answer(ctx context.Context, sid []byte, ends time.Time) (wire.JoinAnswer, *joinRefusal, error) {
	var got wire.JoinAnswer
	var bad *joinRefusal
	err := j.poll(ctx, sid, ends, func() (bool, error) {
		a, err := j.sp.TakeJoinAnswer()
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		case err != nil:
			bad = refused(refusalLimit, fmt.Errorf("sync delivered no whole answer of at most %d bytes: %w", hostanchor.MaxAnswer, err))
			return true, nil
		case !bytes.Equal(a.SID, sid):
			return false, nil
		case a.Ended:
			return false, errCodeEnded
		}
		got = a
		return true, nil
	})
	return got, bad, err
}

// poll asks done until it answers true or an error. It is [errCodeEnded] once ends passes and [errJoinReplaced] once the
// outbox no longer holds message 1 of sid, and it asks both before each look, so that it takes no answer after the code's
// end and none of a later join's code.
func (j *joiner) poll(ctx context.Context, sid []byte, ends time.Time, done func() (bool, error)) error {
	for {
		if !j.e.Clock().Before(ends) {
			return errCodeEnded
		}
		if err := holdsOffer(j.sp, sid); err != nil {
			return err
		}
		if ok, err := done(); ok || err != nil {
			return err
		}
		if err := j.e.Join.Wait(ctx); err != nil {
			return err
		}
	}
}

// holdsOffer is nil while the outbox of sp holds message 1 of sid, and [errJoinReplaced] once it holds another's or none. A
// nil sid holds the outbox only while it holds no message 1, so that a join that prepared after it and wrote its message 1
// first is not overwritten.
func holdsOffer(sp *spool.Spool, sid []byte) error {
	ok, err := sp.JoinOfferIs(sid)
	switch {
	case err != nil:
		return err
	case !ok:
		return errJoinReplaced
	}
	return nil
}

// whileMine runs fn under the state lock only while the outbox holds message 1 of sid ([holdsOffer]), so that a join that a
// later one replaced writes nothing over what the later one wrote.
func (j *joiner) whileMine(ctx context.Context, sid []byte, until time.Time, fn func(*host) error) error {
	h, err := openHost(ctx, j.e)
	if err != nil {
		return err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	for errors.Is(err, state.ErrLocked) && j.e.Clock().Before(until) {
		if err = j.e.Join.Wait(ctx); err == nil {
			unlock, err = h.store.Lock(ctx)
		}
	}
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if err := holdsOffer(h.spool, sid); err != nil {
		return err
	}
	return fn(h)
}

func (j *joiner) publish(ctx context.Context, m wire.JoinOffer, ends time.Time) error {
	err := j.whileMine(ctx, j.sid, ends, func(h *host) error {
		if err := h.spool.DropJoinInbox(); err != nil {
			return err
		}
		return h.spool.WriteJoinOffer(m)
	})
	if err == nil {
		j.sid = m.SID
	}
	return err
}

// release takes the join's message 1 out of the outbox as the join ends, so that sync registers no code that the join no
// longer shows. It waits for releaseWait and not until the code's end, which has passed when the last code ended
// unanswered.
func (j *joiner) release(ctx context.Context) error {
	if j.sid == nil {
		return nil
	}
	err := j.whileMine(ctx, j.sid, j.e.Clock().Add(releaseWait), func(h *host) error { return h.spool.RemoveJoinOffer() })
	if errors.Is(err, errJoinReplaced) {
		return nil
	}
	return err
}

const (
	refusalLimit       = "Limit"
	refusalPoint       = "Point"
	refusalConfirm     = "Confirm"
	refusalForm        = "Form"
	refusalName        = "Name"
	refusalInvalid     = "Invalid"
	refusalKey         = "Key"
	refusalQuorum      = "Quorum"
	refusalAnchor      = "Anchor"
	refusalCoordinator = "Coordinator"
	refusalDeclined    = "Declined"
)

type joinRefusal struct {
	reason string
	err    error
}

func (r *joinRefusal) Error() string { return r.reason + ": " + r.err.Error() }
func (r *joinRefusal) Unwrap() error { return r.err }

func refused(reason string, err error) *joinRefusal { return &joinRefusal{reason: reason, err: err} }

// take runs the server's steps 2 to 5 on 1 answer, in their order: the PAKE, which checks Tb before any field of the answer
// is read, its form and fields, the coordinator, and the policy anchor. The Ta it returns goes out only once root has
// confirmed and the pending join is on disk.
func (j *joiner) take(run *cpace.Initiator, got wire.JoinAnswer) (hostanchor.Answer, []byte, *joinRefusal) {
	ta, err := run.Finish(got.YB, got.Answer, got.TB)
	switch {
	case errors.Is(err, cpace.ErrPoint):
		return hostanchor.Answer{}, nil, refused(refusalPoint, err)
	case err != nil:
		return hostanchor.Answer{}, nil, refused(refusalConfirm, err)
	}
	a, err := hostanchor.DecodeAnswer(got.Answer)
	if err != nil {
		return hostanchor.Answer{}, nil, refused(answerReason(err), err)
	}
	if r := j.sameCoordinator(a); r != nil {
		return hostanchor.Answer{}, nil, r
	}
	if err := a.CheckPolicyKeys(); err != nil {
		return hostanchor.Answer{}, nil, refused(refusalAnchor, err)
	}
	return a, ta, nil
}

// answerReasons map the sentinels of [hostanchor.DecodeAnswer]'s errors to refusal reasons, in the order in which they are
// asked: a cap first, since Limit wins over Anchor, and the policy anchor's own sentinels before the answer's.
var answerReasons = []struct {
	sentinel error
	reason   string
}{
	{canon.ErrLimit, refusalLimit},
	{policydoc.ErrKey, refusalKey},
	{policydoc.ErrQuorum, refusalQuorum},
	{hostanchor.ErrPolicyAnchor, refusalInvalid},
	{hostanchor.ErrAnchor, refusalAnchor},
	{bundle.ErrName, refusalName},
	{bundle.ErrInvalid, refusalInvalid},
}

func answerReason(err error) string {
	for _, r := range answerReasons {
		if errors.Is(err, r.sentinel) {
			return r.reason
		}
	}
	return refusalForm
}

// sameCoordinator holds the anchor to the coordinator that this join registered with, by the bytes of its URL as message 1
// wrote it and of its pin. The same pin is the same root, since [hostanchor.DecodeAnswer] takes only the root whose DER
// that pin hashes.
func (j *joiner) sameCoordinator(a hostanchor.Answer) *joinRefusal {
	if a.CoordinatorURL != j.coord.URL() || a.Anchor.Coordinator.Pin().String() != j.coord.Pin().String() {
		return refused(refusalCoordinator, errors.New("the anchor names another coordinator than this server registered with"))
	}
	return nil
}

// confirm first holds the answer's account check to --expect-account, byte for byte, before anything is asked, and refuses
// a mismatch as [refusalDeclined]. On a terminal it then asks root once whether the owner's device shows the same account
// check, and only [isYes] is a yes. A terminal that closes or fails, or a later join, ends the join.
func (j *joiner) confirm(ctx context.Context, a hostanchor.Answer, sid []byte, ends time.Time) *joinRefusal {
	check, err := agentdoc.AccountCheck(a.Tenant, a.Anchor.Threshold, a.Anchor.AdminKeys)
	if err != nil {
		return refused(refusalAnchor, err)
	}
	if j.expect != "" && check != j.expect {
		return refused(refusalDeclined, fmt.Errorf("the answer is from the account with the account check %s, and --expect-account gave %s", check, j.expect))
	}
	if j.term == nil {
		return nil
	}
	ask, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	watched := make(chan struct{})
	go func() { defer close(watched); j.watchEnd(ask, stop, sid, ends) }()
	line, err := j.term.Ask(ask, accountLines(a, check)+fmt.Sprintf("Does the owner's Tilism Access app show the account check %s? [y/N] ", check))
	closed := context.Cause(ask)
	stop(nil)
	<-watched
	switch {
	case err == nil && isYes(line):
		return nil
	case err == nil:
		return refused(refusalDeclined, errors.New("root did not answer yes"))
	case closed != nil:
		return refused(refusalDeclined, fmt.Errorf("the question closed before root answered: %w", closed))
	}
	return refused(refusalDeclined, errors.Join(errJoinClosed, err))
}

// watchEnd closes root's question by stop once askMargin before ends has come, a later join has replaced this one, or sync
// delivers the end of the code of sid. It asks the clock and the outbox before it takes anything from the inbox, so that it
// never takes a later join's answer.
func (j *joiner) watchEnd(ctx context.Context, stop context.CancelCauseFunc, sid []byte, ends time.Time) {
	for {
		if !j.e.Clock().Before(ends.Add(-askMargin)) {
			stop(errAskEnded)
			return
		}
		if err := holdsOffer(j.sp, sid); err != nil {
			stop(err)
			return
		}
		if a, err := j.sp.TakeJoinAnswer(); err == nil && a.Ended && bytes.Equal(a.SID, sid) {
			stop(errCodeEnded)
			return
		}
		if j.e.Join.Wait(ctx) != nil {
			return
		}
	}
}

// isYes is whether root's line is a yes: `y` or `yes` in any case, once the blanks at its ends are trimmed. Every other line,
// an empty one included, is a decline.
func isYes(line string) bool {
	line = strings.Trim(line, " \t")
	return strings.EqualFold(line, "y") || strings.EqualFold(line, "yes")
}

// accountLines show root the server name, the tenant ID, the account check, and the full fingerprint of each admin key in
// the anchor's order beside its label.
func accountLines(a hostanchor.Answer, check string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s will join this account once its owner approves:\n  tenant         %s\n  account check  %s\n", a.Server, a.Tenant, check)
	for i, k := range a.Anchor.AdminKeys {
		lead := "                 "
		if i == 0 {
			lead = "  owner keys     "
		}
		fmt.Fprintf(&b, "%s%s  (the account calls it %q)\n", lead, ssh.FingerprintSHA256(k), a.Labels[i])
	}
	return b.String()
}

// keep writes the pending join of a and then message 3 with ta, under the state lock and only while this join's message 1 is
// in the outbox ([joiner.whileMine]). The store's write is synced with its directory before Ta is written.
func (j *joiner) keep(ctx context.Context, a hostanchor.Answer, ta, sid []byte, ends time.Time) (state.PendingJoin, error) {
	var p state.PendingJoin
	err := j.whileMine(ctx, sid, ends, func(h *host) error {
		var err error
		if p, err = j.setPending(ctx, h, a); err != nil {
			return errors.Join(err, h.spool.WriteJoinOutcome(outcomeRefused(sid)))
		}
		return h.spool.WriteJoinOutcome(wire.JoinOutcome{SID: sid, TA: ta})
	})
	return p, err
}

// setPending writes the pending join of a on a server that may still join. The caller holds the lock.
func (j *joiner) setPending(ctx context.Context, h *host, a hostanchor.Answer) (state.PendingJoin, error) {
	if _, err := h.mayJoin(ctx); err != nil {
		return state.PendingJoin{}, err
	}
	p := state.PendingJoin{Anchor: a.Anchor, Policy: a.Policy, Expires: j.e.Clock().Add(pendingLife)}
	return p, h.store.SetPendingJoin(ctx, p)
}

// refuse sends message 3's refusal for the code of sid and tells root why on the terminal. Its error is a refusal that ends
// the join, a closed terminal or a later join, and every other is nil, so that the join goes on to a new code.
func (j *joiner) refuse(ctx context.Context, sid []byte, ends time.Time, why error) error {
	err := j.whileMine(ctx, sid, ends, func(h *host) error { return h.spool.WriteJoinOutcome(outcomeRefused(sid)) })
	if errors.Is(why, errJoinClosed) || errors.Is(why, errJoinReplaced) {
		if errors.Is(err, errJoinReplaced) {
			err = nil
		}
		return errors.Join(why, err)
	}
	if err != nil {
		return err
	}
	j.say(fmt.Sprintf("The code did not match, or its answer was refused (%v). This server shows a new code.", why))
	return nil
}

func outcomeRefused(sid []byte) wire.JoinOutcome { return wire.JoinOutcome{SID: sid, Refused: true} }

func (j *joiner) showCode(code string) error {
	shown := fmt.Sprintf("%s-%s-%s", code[:4], code[4:8], code[8:])
	if j.codes != nil {
		if err := j.codes.writeCode(shown); err != nil {
			return fmt.Errorf("write the code for --code-out: %w", err)
		}
	}
	if j.term == nil {
		return nil
	}
	if err := j.term.Show(fmt.Sprintf("Type this code in the owner's Tilism Access app within 15 minutes: %s\n", shown)); err != nil {
		return errors.Join(errJoinClosed, err)
	}
	return nil
}

// say tells root how the join goes, on the terminal, or as a note when the join has no terminal. It never holds a code.
func (j *joiner) say(text string) {
	if j.term == nil || j.term.Show(text+"\n") != nil {
		note(j.e, "%s", text)
	}
}
