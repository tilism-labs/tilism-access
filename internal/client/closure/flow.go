package closure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Held is the owner state of 1 run under its locks. Tenant is read before anything else, so that a --confirm-tenant of
// another account reads nothing from the coordination service, and only Post carries a call token.
type Held interface {
	Tenant() string
	Service() (*svc.Service, error)
	// Head is the verified head that this device follows and the verifier that verified it. A state that follows no
	// published policy is [ErrNoHead].
	Head(ctx context.Context) (policydoc.Parsed, sigdoc.Verifier, error)
	Candidate(ctx context.Context) (*commonv1.Entry, error)
	Methods(ctx context.Context) (*ownerv1.ListSignInMethodsResponse, error)
	// Key is the key that signs for this device, read from the state with nothing opened, so no passphrase or touch is
	// asked before the owner's yes. Its Pub is nil when no key here can sign.
	Key() (Key, error)
	Asking(what string) string
	Open(ctx context.Context) (Signer, error)
	// Post sends the closure under a call token of this device's admin key, because only an admin key may call
	// OwnerService.PostClosure.
	Post(ctx context.Context, closure *commonv1.Entry) (*ownerv1.PostClosureResponse, error)
	Release()
}

// Key is the key that signs for this device: its label, its recorded public key, and whether it is a key file. A closure
// signature always takes a fresh user approval, which a key file can't give, so a key file never signs a closure.
type Key struct {
	Label string
	Pub   ssh.PublicKey
	File  bool
}

// Signer is this device's admin key, opened after the owner's yes. SignClosure registers doc with the signing gate and
// returns the armored signature.
type Signer interface {
	SignClosure(doc []byte) ([]byte, error)
}

// Flow is `tilism account close`. End is the 1 deleter of an owner state, and Err, which is never nil, is where the run
// tells the owner what each touch of the key is for, before the touch.
type Flow struct {
	Hold func(ctx context.Context) (Held, error)
	End  func(ctx context.Context, tenant string) (*publish.EndReport, error)
	Now  func() time.Time
	Err  io.Writer
}

// The key touches once for the closure's signature and once for the call token of each post, and a resend is a post of
// its own with a token of its own.
const (
	askSign   = "the closure, which closes your account"
	askPost   = "the post of the closure, which closes your account"
	askResend = "the post of the same closure again, because the first got no answer"
)

func (r *run) say(what string) {
	_, _ = fmt.Fprintln(r.f.Err, r.h.Asking(what))
}

// Input is what the owner gave the run. Preview is `--json` without --confirm-head, which signs nothing, and Ask returns
// nil only on the owner's yes and is nil in the `--json` forms, whose yes is ConfirmHead.
type Input struct {
	Tenant      string
	ConfirmHead string
	Preview     bool
	Ask         func(r Result) error
}

// Result is what the run found and did, which the screen and the `--json` document show. Followed is that step 1 passed,
// so the rest is filled in as far as the run got.
type Result struct {
	Followed  bool
	Tenant    string
	Version   uint64
	Hash      string
	CreatedAt time.Time
	Methods   []Method
	Servers   int
	Agents    int
	Devices   int
	Threshold uint64
	SignedBy  []string
	Met       bool
	Signs     string
	Closes    bool
	Signed    []string
	Deleted   bool
	Ended     *publish.EndReport
}

type Method struct {
	Kind string
	Name string
}

// Run closes the account. Every end that returns a Result with Followed set is the document's, a stop included, and
// every other error came before step 1 passed.
func (f Flow) Run(ctx context.Context, in Input) (Result, error) {
	h, err := f.Hold(ctx)
	if err != nil {
		return Result{}, err
	}
	r := &run{f: f, in: in, h: h}
	defer r.release()
	if err := r.close(ctx); !errors.Is(err, errDone) {
		return r.res, err
	}
	return r.res, nil
}

type run struct {
	f        Flow
	in       Input
	h        Held
	released bool
	res      Result

	head     policydoc.Doc
	verifier sigdoc.Verifier
	service  *svc.Service
	doc      []byte
	exp      time.Time
	sigs     [][]byte
	signers  []ssh.PublicKey
	own      Key
	key      ssh.PublicKey
}

func (r *run) release() {
	if !r.released {
		r.released = true
		r.h.Release()
	}
}

func (r *run) close(ctx context.Context) error {
	for _, step := range []func(context.Context) error{r.follow, r.canClose, r.candidate, r.methods, r.plan, r.ask, r.sign, r.post} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

var errDone = errors.New("closure: done")

// follow holds the state to --confirm-tenant and its signing key to one that can give a closure's approval before
// anything is read, and holds --confirm-head, when given, to the verified head's hash before anything is signed.
func (r *run) follow(ctx context.Context) error {
	if r.h.Tenant() != r.in.Tenant {
		return ErrOtherTenant
	}
	key, err := r.h.Key()
	if err != nil {
		return err
	}
	if key.File {
		return ErrKeyFile
	}
	r.own = key
	service, err := r.h.Service()
	if err != nil {
		return err
	}
	parsed, v, err := r.h.Head(ctx)
	if err != nil {
		return err
	}
	if r.in.ConfirmHead != "" && r.in.ConfirmHead != parsed.Hash() {
		return ErrHeadNotConfirmed
	}
	r.head, r.verifier, r.service = parsed.Doc(), v, service
	r.res = Result{Followed: true, Tenant: r.in.Tenant, Version: r.head.Version, Hash: parsed.Hash(),
		Servers: r.head.Hosts.Len(), Agents: r.head.Agents.Len(), Devices: r.head.ReadKeys.Len(), Threshold: r.head.AdminThreshold}
	return nil
}

func (r *run) canClose(context.Context) error {
	switch err := policydoc.ClosureShortfall(r.head, nil); {
	case errors.Is(err, policydoc.ErrCannotClose):
		return fmt.Errorf("%w: %w", ErrTooFewDevices, err)
	case err != nil && !errors.Is(err, policydoc.ErrQuorum):
		return err
	}
	return nil
}

// candidate is step 3: the live candidate is checked against the verified head and its signatures verified under the head's
// closure keys before anything is signed over it.
func (r *run) candidate(ctx context.Context) error {
	entry, err := r.h.Candidate(ctx)
	if err != nil {
		return err
	}
	now := r.f.Now()
	if entry == nil {
		return r.build(now)
	}
	c, err := readauth.ParseClosure(entry.GetObject())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCandidateRefused, err)
	}
	if err := c.Check(r.in.Tenant, []*svc.Service{r.service}, r.named(), now); err != nil {
		return fmt.Errorf("%w: %w", ErrCandidateRefused, err)
	}
	verified, err := r.verifier.VerifyAll(ctx, policydoc.ClosureKeys(r.head), readauth.ClosureNamespace, entry.GetObject(), entry.GetSigs(), 1)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCandidateRefused, err)
	}
	r.doc, r.sigs, r.signers = verified.Message(), entry.GetSigs(), verified.Keys()
	r.exp = time.Unix(c.Claims().Exp, 0)
	return nil
}

func (r *run) build(now time.Time) error {
	aud, err := readauth.Audience(r.in.Tenant, r.service)
	if err != nil {
		return err
	}
	doc, err := readauth.ClosurePayload(aud, r.named(), now)
	if err != nil {
		return err
	}
	c, err := readauth.ParseClosure(doc)
	if err != nil {
		return err
	}
	r.doc, r.exp = doc, time.Unix(c.Claims().Exp, 0)
	return nil
}

func (r *run) named() readauth.Named {
	return readauth.Named{Head: r.res.Hash, Version: r.res.Version}
}

// methods is step 4: the owner must see the sign-in methods before a closure frees them, so a read that fails ends the
// run and never shows an empty list.
func (r *run) methods(ctx context.Context) error {
	m, err := r.h.Methods(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMethodsUnread, err)
	}
	r.res.CreatedAt = time.Unix(int64(m.GetAccountCreatedAt()), 0) //nolint:gosec // Unix seconds of the service's clock, far below 2^63
	for _, sm := range m.GetMethods() {
		r.res.Methods = append(r.res.Methods, Method{Kind: sm.GetKind(), Name: methodName(sm)})
	}
	return nil
}

func methodName(m *ownerv1.SignInMethod) string {
	switch {
	case m.Email != nil:
		return m.GetEmail()
	case m.Login != nil:
		return m.GetLogin()
	}
	return m.GetPasskeyLabel()
}

// plan is what step 6 will sign: this device's key when it is 1 of the head's closure keys that the candidate lacks, so a
// recovery key, a key that no head holds and a key that signed already sign nothing.
func (r *run) plan(context.Context) error {
	if key := r.own.Pub; key != nil && isClosureKey(r.head, key) && !holds(r.signers, key) {
		r.key, r.res.Signs = key, r.own.Label
		r.res.Closes = policydoc.ClosureShortfall(r.head, append(append([]ssh.PublicKey(nil), r.signers...), key)) == nil
	}
	r.tally()
	return nil
}

func (r *run) tally() {
	r.res.SignedBy = labelsOf(r.head, r.signers)
	r.res.Met = policydoc.ClosureShortfall(r.head, r.signers) == nil
}

// ask ends the preview, and the terminal asks once. The `--json` form has no question to show the screen with, so the run
// writes it, because every device that signs shows the owner all of it before the touch.
func (r *run) ask(context.Context) error {
	switch {
	case r.in.Preview:
		return errDone
	case r.in.Ask != nil:
		return r.in.Ask(r.res)
	}
	for _, line := range Screen(r.res) {
		_, _ = fmt.Fprintln(r.f.Err, line)
	}
	return nil
}

func (r *run) lapsed() bool { return !r.f.Now().Before(r.exp) }

// sign keeps this device's signature only when it verifies under the head's closure keys as that key's, so that no other
// key, a read key included, adds a signature. A yes after the closure's life spends no touch, because the service refuses
// it as `Expired`.
func (r *run) sign(ctx context.Context) error {
	if r.key == nil {
		return errDone
	}
	if r.lapsed() {
		return ErrExpired
	}
	r.say(askSign)
	s, err := r.h.Open(ctx)
	if err != nil {
		return err
	}
	sig, err := s.SignClosure(r.doc)
	if err != nil {
		return err
	}
	got, err := sshsig.Verify(policydoc.ClosureKeys(r.head), readauth.ClosureNamespace, r.doc, sig)
	if err != nil || !sameKey(got, r.key) {
		return fmt.Errorf("closure: the signature is not %s's under your account's policy, so nothing was sent: %w", r.res.Signs, errors.Join(err, errNotOwnKey))
	}
	r.sigs = append(append([][]byte(nil), r.sigs...), sig)
	r.signers = append(r.signers, r.key)
	r.res.Signed = []string{r.res.Signs}
	r.tally()
	return nil
}

var errNotOwnKey = errors.New("closure: signed by another key than this device's")

// post sends the closure under a call token of this device's key, and resends a post that got no answer once, with the
// same bytes, while the closure lives. An answer that the tenant is gone ends the account here only when the posted
// signers meet the need.
func (r *run) post(ctx context.Context) error {
	entry := &commonv1.Entry{Object: r.doc, Sigs: r.sigs}
	r.say(askPost)
	resp, err := r.h.Post(ctx, entry)
	if coordinator.NoReply(err) {
		if r.lapsed() {
			return fmt.Errorf("%w: %w", ErrExpired, err)
		}
		r.say(askResend)
		if resp, err = r.h.Post(ctx, entry); err != nil {
			return r.resendFailure(err)
		}
	}
	if err != nil {
		return r.postFailure(err)
	}
	if resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		return refusalOf(resp.GetRefusal())
	}
	if !resp.GetDeleted() {
		return nil
	}
	return r.end(ctx)
}

func (r *run) resendFailure(err error) error {
	if coordinator.NoReply(err) {
		return fmt.Errorf("%w: %w", ErrService, err)
	}
	return r.postFailure(err)
}

// postFailure maps a post that failed with an answer. An `unauthenticated` of an unknown tenant ([coordinator.NotKnown])
// means another device closed the account first, and it is asked before the remote check, because it is a remote code too.
// Any other Connect code of the service's own is the stop `refused`, and any other error is as it is.
func (r *run) postFailure(err error) error {
	var ce *connect.Error
	switch {
	case coordinator.NotKnown(err):
		return fmt.Errorf("%w: %w", notKnown(r.in.Tenant), err)
	case errors.As(err, &ce) && ce.IsRemote():
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return err
}

var refusalStops = map[ownerv1.Refusal]error{
	ownerv1.Refusal_REFUSAL_STALE:   ErrHeadMoved,
	ownerv1.Refusal_REFUSAL_EXPIRED: ErrExpired,
	ownerv1.Refusal_REFUSAL_WINDOW:  ErrClockOff,
}

// refusalOf is the stop of a refused post: its own for a reason of [refusalStops], and [ErrRefused] for every other reason,
// one that this build doesn't know included.
func refusalOf(reason ownerv1.Refusal) error {
	if err, ok := refusalStops[reason]; ok {
		return err
	}
	return fmt.Errorf("%w: %s", ErrRefused, reason)
}

// end is step 8. EndAccount retires this device's keys, so a `deleted` that the posted signers don't meet the need with
// erases nothing. Only then are the owner locks let go and the account ended.
func (r *run) end(ctx context.Context) error {
	if err := policydoc.ClosureShortfall(r.head, r.signers); err != nil {
		return fmt.Errorf("%w: %w", notKnown(r.in.Tenant), err)
	}
	r.res.Deleted = true
	r.release()
	report, err := r.f.End(ctx, r.in.Tenant)
	r.res.Ended = report
	if err != nil {
		return endFailed(r.in.Tenant, err)
	}
	return nil
}

func isClosureKey(head policydoc.Doc, key ssh.PublicKey) bool {
	return holds(policydoc.ClosureKeys(head), key)
}

func holds(keys []ssh.PublicKey, key ssh.PublicKey) bool {
	for _, k := range keys {
		if sameKey(k, key) {
			return true
		}
	}
	return false
}

func sameKey(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && sshsig.SecretID(a) == sshsig.SecretID(b)
}

func labelsOf(head policydoc.Doc, signers []ssh.PublicKey) []string {
	labels := []string{}
	for _, ak := range head.AdminKeys.All() {
		if k, err := names.KeyLine(ak.Key); err == nil && holds(signers, k) {
			labels = append(labels, ak.Label)
		}
	}
	return labels
}
