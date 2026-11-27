package approver

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// A refusal is logged once and never sent: only the approval of a request goes to the coordinator.
const (
	decisionApproved = "approved"
	decisionRefused  = "refused"
	decisionLost     = "lost"

	reasonUnverified = "unverified"
	reasonWindow     = "window"
	reasonReplayed   = "replayed"
	// reasonNotCovered is a request outside checks 1 to 7 of the scope, which the coordinator lists to no delegate.
	reasonNotCovered = "not_covered"
	// reasonScope is a request that checks 8 to 11 of the scope refuse: the delegate sees it and may not sign it.
	reasonScope = "scope"
	// reasonCheck is a request that a local check refused, and the code of any check that has none of its own.
	reasonCheck      = "rule"
	reasonCIToken    = "ci_token"
	reasonTimeWindow = "time_window"
	// reasonCertificate is a certificate that the approver made and would not sign, check or journal. Nothing of it was
	// journaled or sent.
	reasonCertificate        = "certificate"
	reasonCoordinatorRefused = "coordinator_refused"
)

var (
	// errLost is a certificate that the coordinator did not store because another approval or the request's expiry won
	// (REFUSAL_STALE, REFUSAL_WINDOW). The request is over, and it is no fault.
	errLost = fmt.Errorf("%w: another approval or the request's expiry won", approvaljournal.ErrFinal)
	// errDisagree is a certificate that the approver signed after its own checks and the coordinator refused for scope, key or
	// form, or a request that the coordinator did not know, which an owner has to look at. It is final, because a second
	// upload gets the same answer.
	errDisagree = fmt.Errorf("%w: it refused a certificate that the approver accepted", approvaljournal.ErrFinal)
)

type result struct {
	decision string
	reason   string
	serial   uint64
	cause    error // the reason a certificate was not signed; its text is the approver's own and holds no key
}

func refused(reason string) result { return result{decision: decisionRefused, reason: reason} }

// decide runs the rules of 1 verified request in order and stops at the first that refuses; a refusal is a result and no error. The
// CI token is spent after every other check and the signed, checked certificate, and before the signed line is journaled, so a
// refused request spends nothing. The certificate is journaled before it is uploaded.
func (a *Approver) decide(ctx context.Context, p Pass, req agentdoc.Request, now time.Time) (result, error) {
	if reason := a.refusal(ctx, p, req, now); reason != "" {
		return refused(reason), nil
	}
	cert, err := a.sign(p.Head.Doc(), p.Delegation, req, now)
	if err != nil {
		return unsignable(err)
	}
	if !a.spendToken(ctx, req, now) {
		return refused(reasonCIToken), nil
	}
	if err := a.state.Journal.Sign(req, cert.Marshal()); err != nil {
		return unsignable(err)
	}
	err = a.state.Journal.Post(ctx, req.ID, a.upload)
	if r, ok := answer(cert.Serial, err); ok {
		return r, nil
	}
	return result{}, err
}

// answered is what the coordinator said to an uploaded certificate. The result holds no decision when the call failed and got
// no answer.
type answered struct {
	result
	took time.Duration
}

// recordAnswers wraps upload to keep what came of each [State.Resume] upload in into, by request ID. A request whose upload
// got no answer is kept too, so that the pass does not take its still-journaled certificate for a replay.
func recordAnswers(upload approvaljournal.Upload, into map[string]answered) approvaljournal.Upload {
	return func(ctx context.Context, id string, cert []byte) error {
		started := time.Now()
		err := upload(ctx, id, cert)
		var serial uint64
		if c, perr := approvaljournal.ParseCert(cert); perr == nil {
			serial = c.Serial
		}
		r, _ := answer(serial, err)
		into[id] = answered{result: r, took: time.Since(started)}
		return err
	}
}

// unsignable is the outcome of a certificate that could not be made, checked or journaled: the refusal of this 1 request,
// no failure of the pass. Only an [approvaljournal.ErrJournal] is the pass's.
func unsignable(err error) (result, error) {
	if errors.Is(err, approvaljournal.ErrJournal) {
		return result{}, err
	}
	return result{decision: decisionRefused, reason: reasonCertificate, cause: err}, nil
}

// answer is the result of an upload that the coordinator answered, and false for a call that failed, which has no result
// yet.
func answer(serial uint64, err error) (result, bool) {
	switch {
	case err == nil:
		return result{decision: decisionApproved, serial: serial}, true
	case errors.Is(err, errLost):
		return result{decision: decisionLost, serial: serial}, true
	case errors.Is(err, errDisagree):
		return result{decision: decisionRefused, reason: reasonCoordinatorRefused, serial: serial}, true
	}
	return result{}, false
}

// refusal is the reason code of the first rule that refuses req, or "" when none does. It never spends the CI token, which
// [Approver.decide] spends once the certificate is signed.
func (a *Approver) refusal(ctx context.Context, p Pass, req agentdoc.Request, now time.Time) string {
	doc := p.Head.Doc()
	ttl := time.Duration(req.TTL) * time.Second //nolint:gosec // DecodeRequest holds ttl_s to policydoc.MinTTL..MaxTTL
	q := Query{ID: req.ID, Agent: req.Agent, Host: req.Host, Account: req.Account, Command: req.Command, TTL: ttl, Doc: doc, Now: now}
	switch {
	case agentdoc.CheckStoredWindow(req.TS, now) != nil:
		return reasonWindow
	case a.state.Journal.Signed(req.ID):
		return reasonReplayed
	case policydoc.DelegateCovers(doc, p.Delegation, req.Agent, req.Host, req.Account, now) != nil:
		return reasonNotCovered
	case policydoc.DelegateAllows(doc, p.Delegation, req.Agent, req.Host, req.Account, req.Command, ttl, now) != nil:
		return reasonScope
	}
	if err := delegatecheck.RunChecks(ctx, a.checks, q); err != nil {
		return checkReason(err)
	}
	return ""
}

// spendToken is false when the owner's CI check refuses req's signed ci_token, with the reason code [reasonCIToken], and
// true when it spends it or the owner has no CI check. The error behind a refusal never names the token.
func (a *Approver) spendToken(ctx context.Context, req agentdoc.Request, now time.Time) bool {
	return a.ci == nil || a.ci.spend(ctx, req.CIToken, now) == nil
}

// checkReason is the code of the check that names itself, and [reasonCheck] for the rest, including a check that errored
// or panicked.
func checkReason(err error) string {
	if errors.Is(err, ErrTimeWindow) {
		return reasonTimeWindow
	}
	return reasonCheck
}

// sign makes the certificate that [approval.Build] gives for req, signs it with the delegate key, and returns it only when
// [approval.CheckDelegateCert], the coordinator's check, accepts it as signed. So a key that signs under another key than its
// public key says goes no further.
func (a *Approver) sign(d policydoc.Doc, delegation string, req agentdoc.Request, now time.Time) (*ssh.Certificate, error) {
	cert, err := approval.Build(d, a.tenant, a.key.PublicKey(), req, now)
	if err != nil {
		return nil, err
	}
	if err := cert.SignCert(rand.Reader, a.key); err != nil {
		return nil, fmt.Errorf("approver: sign: %w", err)
	}
	if err := approval.CheckDelegateCert(d, a.tenant, delegation, req, cert, now); err != nil {
		return nil, err
	}
	return cert, nil
}

// upload sends a journaled certificate with Approve and returns nil once the coordinator holds those bytes. A request
// approved first by another or expired is [errLost]; a refusal for scope, key or form, an unknown request and an unknown
// verdict are [errDisagree]. Any other failure is the call's own, and the journal offers the certificate again.
func (a *Approver) upload(ctx context.Context, id string, cert []byte) error {
	resp, err := call(ctx, "approve", func(ctx context.Context) (*approverv1.ApproveResponse, error) {
		return a.coord.Approve(ctx, &approverv1.ApproveRequest{Id: id, Cert: cert})
	})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return errDisagree
	case err != nil:
		return err
	}
	switch v := resp.GetVerdict(); {
	case v == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED || v == ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return nil
	case v == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && (resp.GetRefusal() == ownerv1.Refusal_REFUSAL_STALE || resp.GetRefusal() == ownerv1.Refusal_REFUSAL_WINDOW):
		return errLost
	default:
		return fmt.Errorf("%w: %s", errDisagree, resp.GetRefusal())
	}
}

// record counts a result and logs it. A request that the coordinator lists on every pass is logged once per decision and
// reason, from a bounded set that starts over when full.
func (a *Approver) record(ctx context.Context, t *Tally, req agentdoc.Request, r result, took time.Duration) {
	level := slog.LevelInfo
	switch r.decision {
	case decisionApproved:
		t.Approved++
	case decisionLost:
		t.Lost++
	default:
		t.Refused[r.reason]++
		if r.reason == reasonCertificate || r.reason == reasonCoordinatorRefused {
			level = slog.LevelError
		}
	}
	if r.decision != decisionApproved && !a.once(req.ID+" "+r.decision+" "+r.reason) {
		return
	}
	attrs := []slog.Attr{
		slog.String("request_id", req.ID), slog.String("agent", req.Agent), slog.String("host", req.Host),
		slog.String("account", req.Account), slog.Uint64("ttl_s", req.TTL), slog.String("decision", r.decision),
		slog.Int64("duration_ms", took.Milliseconds()),
	}
	if r.reason != "" {
		attrs = append(attrs, slog.String("reason_code", r.reason))
	}
	if r.serial != 0 {
		attrs = append(attrs, slog.Uint64("serial", r.serial))
	}
	if r.cause != nil {
		attrs = append(attrs, slog.String("err", r.cause.Error()))
	}
	a.log.LogAttrs(ctx, level, "decision", attrs...)
}

// warnOnce logs err once. Its text is the approver's own: the coordinator's words never reach an error.
func (a *Approver) warnOnce(msg string, err error) {
	if a.once(err.Error()) {
		a.log.Warn(msg, slog.String("err", err.Error()))
	}
}

func (a *Approver) once(key string) bool {
	if _, seen := a.logged[key]; seen {
		return false
	}
	if len(a.logged) >= maxLogged {
		clear(a.logged)
	}
	a.logged[key] = struct{}{}
	return true
}
