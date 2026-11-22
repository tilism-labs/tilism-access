package join

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	maxJoinCalls = 4
	retryEvery   = 2 * time.Second
	pollEvery    = 5 * time.Second
	// callTimeout holds each send and each read to 30 s, so a service that never answers costs 30 s and not a call token's 5
	// minutes. The 4 sends and 3 waits then take under 130 s, inside the coordinator's 300 s window for the join's ts.
	callTimeout = 30 * time.Second
	// maxStateCalls caps the reads of the invite's state, so a run whose clock does not move still ends; the run's
	// deadline ends the others.
	maxStateCalls = int(InviteLife/pollEvery) + 1
)

// Each error message ends with what the person at the machine does next, and none repeats a word of the token.
var (
	// ErrTokenUsed is an invite that was cancelled: the owner cancelled it or its token was used twice. The service can't
	// tell the two apart, and the second user may be this machine's own rerun of an interrupted earlier run.
	ErrTokenUsed = errors.New("this invite is cancelled. Your owner cancelled it, or its token was used twice, by someone else or by an earlier run of this command on this machine. Ask your owner for a new one")
	// ErrWaitInterrupted is a wait that ended with the context after the join was sent. The join stands and its bytes are gone
	// with the process, so a rerun with the same token would cancel the invite.
	ErrWaitInterrupted = errors.New("the wait for the owner's approval was interrupted after this machine's join was sent, so this token can't be used again. Ask your owner for a new token")
	ErrTokenExpired    = errors.New("this token has expired. Ask your owner for a new one")
	ErrAlreadyApproved = errors.New("this token's invite is approved already. Ask your owner for a new token")
	ErrCancelled       = errors.New("the owner's device cancelled the invite: the code didn't match, or the token was used twice. Ask your owner for a new token")
	// ErrNotDecided is an invite that the reads showed as undecided for as long as an invite lives ([InviteLife]). A run
	// whose last read failed gets [ErrStateUnread] instead.
	ErrNotDecided = errors.New("the owner did not approve this agent in time. Ask your owner for a new token")
	// ErrStateUnread is a wait that ended while its last read was failing, so the run can't tell whether the owner
	// approved. The join stands, so a rerun with the same token would cancel the invite.
	ErrStateUnread = errors.New("the invite's state could not be read before the wait ended, so this run can't tell whether the owner approved this agent. Ask your owner for a new token")
	ErrJoinRefused = errors.New("the coordination service refused this machine's join")
)

var errJoinInput = errors.New("join: the machine's key, the output and the clock are all needed")

type JoinInput struct {
	Token string
	Out   io.Writer
	Now   func() time.Time
	// Sleep waits for d or until ctx ends, and returns ctx's error then. It is time itself when it is nil.
	Sleep func(ctx context.Context, d time.Duration) error

	bounds bounds
}

// bounds are the limits of 1 run, and a zero field is the limit's constant. The send has its own field because it also
// covers the connection's set-up, which a loaded machine can overrun under a read limit of a few milliseconds.
type bounds struct {
	sendTimeout   time.Duration
	readTimeout   time.Duration
	life          time.Duration
	maxStateCalls int
}

func (b bounds) orDefault() bounds {
	if b.sendTimeout <= 0 {
		b.sendTimeout = callTimeout
	}
	if b.readTimeout <= 0 {
		b.readTimeout = callTimeout
	}
	if b.life <= 0 {
		b.life = InviteLife
	}
	if b.maxStateCalls <= 0 {
		b.maxStateCalls = maxStateCalls
	}
	return b
}

// Result is what an approved machine keeps. The anchor is the head that the token named, which the agent's follower
// trusts first.
type Result struct {
	Agent         string
	Tenant        string
	Service       *svc.Service
	AnchorVersion uint64
	AnchorHash    string
}

// Join joins this machine to the invite of in.Token, shows its pairing code and waits for the owner's approval. It signs the
// join once and sends the same bytes on every retry, since other bytes after a stored join cancel the invite. A context that
// ends the wait after the join was sent ends the run with [ErrWaitInterrupted].
func Join(ctx context.Context, agent ssh.Signer, in JoinInput) (Result, error) {
	tok, err := DecodeToken(in.Token)
	if err != nil {
		return Result{}, err
	}
	return joinWith(ctx, tok, agent, in)
}

// joinWith is [Join] for a token that was read. It clears the token's secret on every return.
func joinWith(ctx context.Context, tok Token, agent ssh.Signer, in JoinInput) (Result, error) {
	defer tok.Forget()
	if agent == nil || in.Out == nil || in.Now == nil {
		return Result{}, errJoinInput
	}
	acct := tok.Account()
	service, err := svc.New(acct.URL, acct.Pin, "", "")
	if err != nil {
		return Result{}, err
	}
	doc, err := tok.NewJoin(agent.PublicKey(), in.Now())
	if err != nil {
		return Result{}, err
	}
	sigs, err := tok.SignJoin(doc, agent)
	if err != nil {
		return Result{}, err
	}
	b := in.bounds.orDefault()
	j := &joiner{
		tok: tok, service: service, in: in, read: tok.ReadSigner(in.Now), call: tok.CallSigner(in.Now),
		bounds: b, deadline: in.Now().Add(b.life),
	}
	if err := j.sendJoin(ctx, &commonv1.Entry{Object: doc, Sigs: sigs}); err != nil {
		return Result{}, err
	}
	code, err := tok.Code(agent.PublicKey())
	if err != nil {
		return Result{}, err
	}
	if _, err := io.WriteString(in.Out, PairingLine(code)); err != nil {
		return Result{}, fmt.Errorf("the pairing code could not be shown: %w", err)
	}
	if err := j.awaitApproval(ctx); err != nil {
		return Result{}, err
	}
	version, hash := tok.Anchor()
	return Result{Agent: tok.Agent(), Tenant: acct.Tenant, Service: service, AnchorVersion: version, AnchorHash: hash}, nil
}

// PairingLine is the line that shows the pairing code, with the newline. It is the 1 text of that line, for the run that
// joins and for a run that shows the code again.
func PairingLine(code string) string {
	return fmt.Sprintf("Your pairing code is %s. Your owner types it on their device to approve this agent.\n", code)
}

type joiner struct {
	tok        Token
	service    *svc.Service
	in         JoinInput
	read, call coordinator.Signer
	bounds     bounds
	deadline   time.Time
	sends      int
	stateCalls int
}

// sendJoin sends entry until the service says that this machine's join stands, and returns nil then. Any other answer, a
// refused token included, is settled by reading the invite's state.
func (j *joiner) sendJoin(ctx context.Context, entry *commonv1.Entry) error {
	resp, err := j.sendWithRetries(ctx, entry)
	switch {
	case coordinator.Unauthenticated(err):
		return j.settle(ctx)
	case err != nil:
		return fmt.Errorf("the join could not be sent: %w", err)
	}
	verdict := resp.GetVerdict()
	stored := verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED || verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
	switch {
	case stored && resp.GetState() == ownerv1.InviteState_INVITE_STATE_JOINED:
		return nil
	case verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && resp.GetRefusal() != ownerv1.Refusal_REFUSAL_STALE:
		return refusal(resp.GetRefusal(), j.sends > 1)
	}
	return j.settle(ctx)
}

// sendWithRetries sends the same bytes on every retry, up to [maxJoinCalls] calls 2 s apart, because other bytes after a
// stored join cancel the invite. Each send is held to [callTimeout], so the last starts well inside the coordinator's
// window for the join's ts.
func (j *joiner) sendWithRetries(ctx context.Context, entry *commonv1.Entry) (*agentv1.JoinInviteResponse, error) {
	for call := 1; ; call++ {
		j.sends++
		resp, err := j.joinInvite(ctx, entry)
		if err == nil || ctx.Err() != nil || !coordinator.NoReply(err) || call == maxJoinCalls {
			return resp, err
		}
		if err := j.sleep(ctx, retryEvery); err != nil {
			return nil, err
		}
	}
}

func (j *joiner) joinInvite(ctx context.Context, entry *commonv1.Entry) (*agentv1.JoinInviteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, j.bounds.sendTimeout)
	defer cancel()
	return coordinator.JoinInvite(ctx, j.service, j.tok.Account().Tenant, j.call, entry)
}

// settle reads the invite's state after an answer that did not say the join stood, and returns nil only when the invite is
// joined, which means this machine's own join stood.
func (j *joiner) settle(ctx context.Context) error {
	state, err := j.inviteState(ctx)
	switch {
	case coordinator.Unauthenticated(err):
		return ErrTokenExpired
	case err != nil:
		return fmt.Errorf("the invite's state could not be read: %w", err)
	}
	switch state {
	case ownerv1.InviteState_INVITE_STATE_JOINED:
		return nil
	case ownerv1.InviteState_INVITE_STATE_APPROVED:
		return ErrAlreadyApproved
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		return ErrTokenUsed
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		return ErrTokenExpired
	case ownerv1.InviteState_INVITE_STATE_UNSPECIFIED, ownerv1.InviteState_INVITE_STATE_OPEN:
		// An invite that is open after a refusal of this machine's join contradicts the refusal, so nothing here is trusted.
	}
	return fmt.Errorf("%w, and it says that the invite is %s", ErrJoinRefused, state)
}

// awaitApproval reads the invite's state every 5 s until the owner approves. It ends with [ErrNotDecided] at the run's
// deadline or after [maxStateCalls] reads, with [ErrStateUnread] when the last read failed, and at once on a refused read.
// A context that ends the wait gives [ErrWaitInterrupted], because the join was already sent.
func (j *joiner) awaitApproval(ctx context.Context) error {
	var lastErr error
	for j.stateCalls < j.bounds.maxStateCalls {
		if j.stateCalls > 0 {
			if err := j.sleep(ctx, pollEvery); err != nil {
				return interrupted(err)
			}
			if !j.in.Now().Before(j.deadline) {
				break
			}
		}
		state, err := j.inviteState(ctx)
		switch {
		case ctx.Err() != nil:
			return interrupted(ctx.Err())
		case coordinator.Unauthenticated(err):
			return ErrTokenExpired
		case coordinator.Refused(err):
			return fmt.Errorf("the invite's state could not be read: %w", err)
		case err != nil:
			lastErr = err
			continue
		}
		lastErr = nil
		switch state {
		case ownerv1.InviteState_INVITE_STATE_APPROVED:
			return nil
		case ownerv1.InviteState_INVITE_STATE_CANCELLED:
			return ErrCancelled
		case ownerv1.InviteState_INVITE_STATE_EXPIRED:
			return ErrTokenExpired
		case ownerv1.InviteState_INVITE_STATE_UNSPECIFIED, ownerv1.InviteState_INVITE_STATE_OPEN, ownerv1.InviteState_INVITE_STATE_JOINED:
		}
	}
	if lastErr != nil {
		return fmt.Errorf("%w (the last read failed: %w)", ErrStateUnread, lastErr)
	}
	return ErrNotDecided
}

func interrupted(err error) error { return fmt.Errorf("%w: %w", ErrWaitInterrupted, err) }

func (j *joiner) inviteState(ctx context.Context) (ownerv1.InviteState, error) {
	j.stateCalls++
	ctx, cancel := context.WithTimeout(ctx, j.bounds.readTimeout)
	defer cancel()
	resp, err := coordinator.GetInvite(ctx, j.service, j.tok.Account().Tenant, j.read)
	if err != nil {
		return ownerv1.InviteState_INVITE_STATE_UNSPECIFIED, err
	}
	return resp.GetState(), nil
}

func (j *joiner) sleep(ctx context.Context, d time.Duration) error {
	if j.in.Sleep != nil {
		return j.in.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// refusal is the error for a refused join, with the advice that the reason allows. resent says an earlier send may have
// been stored with its answer lost, and since a rerun's other bytes would cancel a stored join, the advice must be true
// whatever that send did.
func refusal(r ownerv1.Refusal, resent bool) error {
	if r == ownerv1.Refusal_REFUSAL_WINDOW && !resent {
		return fmt.Errorf("%w (%s). Check that this machine's clock is right, and run this again with the same token, unless an earlier run of this command sent the join: then ask your owner for a new token", ErrJoinRefused, r)
	}
	return fmt.Errorf("%w (%s). Ask your owner for a new token", ErrJoinRefused, r)
}
