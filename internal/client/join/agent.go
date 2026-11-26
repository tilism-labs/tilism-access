package join

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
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
	// ErrNoServedInvite is a GetInvite answer with no invite, which a coordinator always serves, so this machine has no
	// commitment to check a reveal against and shows no code.
	ErrNoServedInvite = errors.New("the coordination service served no invite with its answer, which it must, so this machine can't check a reveal and shows no code. Your owner's coordination service is at fault: ask your owner to check it")
	// ErrBadAnswer is an answer of GetInvite that breaks the schema's caps ([coordinator.BadAnswer]), such as an invite over
	// its 4,096 bytes. The service serves the same invite again, so the run stops at the first.
	ErrBadAnswer = errors.New("the coordination service sent an answer that breaks the protocol's limits, so this machine shows no code. Your owner's coordination service is at fault: ask your owner to check it")
	// ErrServedInvite is an invite that [agentdoc.TokenAgentInvite] refuses: bytes that are not the token's
	// INVITE_HASH, over the cap, or of another tenant or invite. It wraps that refusal.
	ErrServedInvite = errors.New("the coordination service served an invite that is not the one that this token names, so this machine shows no code. Ask your owner for a new token")
	// ErrBadReveal is a first relayed reveal that names a device the invite has no commitment for, or does not meet that
	// device's commitment, so this machine shows no code and stops. It matches [agentdoc.ErrCommit].
	ErrBadReveal = fmt.Errorf("%w: the first reveal that the coordination service relayed is not one that your owner's device sealed, so this machine shows no code", agentdoc.ErrCommit)
)

var errJoinInput = errors.New("join: the machine's key, the output and the clock are all needed")

// revealGrace is how long past the invite's expires the wait goes on, on its own clock, to allow 30 seconds of skew.
const revealGrace = 30 * time.Second

type JoinInput struct {
	Token string
	// Out receives the pairing code and nothing else.
	Out io.Writer
	Now func() time.Time
	// Sleep waits for d or until ctx ends, and returns ctx's error then. It is time itself when it is nil.
	Sleep func(ctx context.Context, d time.Duration) error
	// Joined runs once [Join] knows that this machine's join stands, before the wait for a reveal begins, so that a caller
	// records the join before anything can end the run. An error from it ends the run with no code shown. [Resume] never
	// runs it.
	Joined func() error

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

// Join joins this machine to the invite of in.Token, shows its pairing code once an owner device reveals, and waits for the owner's
// approval. It signs the join once and sends the same bytes on every retry, since other bytes after a stored join cancel the invite. Once
// this machine's own join stood, it runs in.Joined and then waits as [Resume] does.
func Join(ctx context.Context, agent ssh.Signer, in JoinInput) (Result, error) {
	tok, err := DecodeToken(in.Token)
	if err != nil {
		return Result{}, err
	}
	return joinWith(ctx, tok, agent, in)
}

// Resume is the wait of [Join] for a machine whose join stood in an earlier run: it sends no join, because a second join of 1
// invite would cancel it. It ends at the earlier of [InviteLife] from its start and the invite's expires plus 30 seconds, and
// after at most [maxStateCalls] reads.
func Resume(ctx context.Context, agentKey ssh.PublicKey, in JoinInput) (Result, error) {
	tok, err := DecodeToken(in.Token)
	if err != nil {
		return Result{}, err
	}
	defer tok.Forget()
	if agentKey == nil {
		return Result{}, errJoinInput
	}
	j, err := newJoiner(tok, agentKey, in)
	if err != nil {
		return Result{}, err
	}
	return j.wait(ctx)
}

// joinWith is [Join] for a token that was read. It clears the token's secret on every return.
func joinWith(ctx context.Context, tok Token, agent ssh.Signer, in JoinInput) (Result, error) {
	defer tok.Forget()
	if agent == nil {
		return Result{}, errJoinInput
	}
	j, err := newJoiner(tok, agent.PublicKey(), in)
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
	if err := j.sendJoin(ctx, &commonv1.Entry{Object: doc, Sigs: sigs}); err != nil {
		return Result{}, err
	}
	if in.Joined != nil {
		if err := in.Joined(); err != nil {
			return Result{}, err
		}
	}
	return j.wait(ctx)
}

// newJoiner refuses an input with no output or no clock.
func newJoiner(tok Token, agentKey ssh.PublicKey, in JoinInput) (*joiner, error) {
	if in.Out == nil || in.Now == nil {
		return nil, errJoinInput
	}
	acct := tok.Account()
	service, err := svc.New(acct.URL, acct.Pin, "", "")
	if err != nil {
		return nil, err
	}
	b := in.bounds.orDefault()
	return &joiner{
		tok: tok, agentKey: agentKey, service: service, in: in, read: tok.ReadSigner(in.Now), call: tok.CallSigner(in.Now),
		bounds: b, deadline: in.Now().Add(b.life),
	}, nil
}

func (j *joiner) wait(ctx context.Context) (Result, error) {
	if err := j.await(ctx); err != nil {
		return Result{}, err
	}
	version, hash := j.tok.Anchor()
	acct := j.tok.Account()
	return Result{Agent: j.tok.Agent(), Tenant: acct.Tenant, Service: j.service, AnchorVersion: version, AnchorHash: hash}, nil
}

// PairingLine is the line, with its newline, that shows the pairing code to the person at the machine: the code as its first 4
// characters, a hyphen and its last 4, and device, the owner device where the owner types it.
func PairingLine(code, device string) string {
	if len(code) == 8 {
		code = code[:4] + "-" + code[4:]
	}
	return fmt.Sprintf("Your pairing code is %s. Type it on %s to approve this agent.\n", code, device)
}

type joiner struct {
	tok        Token
	agentKey   ssh.PublicKey
	service    *svc.Service
	in         JoinInput
	read, call coordinator.Signer
	bounds     bounds
	deadline   time.Time
	sends      int
	stateCalls int
	invite     agentdoc.TokenInvite
	checked    bool
	shown      bool // a reveal was taken and its code shown, and no later reveal counts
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

// await reads GetInvite every 5 s, shows the code of the first reveal once it meets its commitment, and returns nil when the
// owner approves. It ends with [ErrNotDecided] at the run's deadline or after [maxStateCalls] reads, with [ErrStateUnread]
// when the last read failed, and at once on a refused read, an [ErrBadAnswer] or a refused reveal. A context that ends the
// wait gives [ErrWaitInterrupted].
func (j *joiner) await(ctx context.Context) error {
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
		resp, err := j.getInvite(ctx)
		switch {
		case ctx.Err() != nil:
			return interrupted(ctx.Err())
		case coordinator.Unauthenticated(err):
			return ErrTokenExpired
		case coordinator.Refused(err):
			return fmt.Errorf("the invite's state could not be read: %w", err)
		case coordinator.BadAnswer(err):
			return fmt.Errorf("%w: %w", ErrBadAnswer, err)
		case err != nil:
			lastErr = err
			continue
		}
		lastErr = nil
		if resp.GetState() == ownerv1.InviteState_INVITE_STATE_APPROVED {
			return nil
		}
		if err := j.takeReveal(resp); err != nil {
			return err
		}
		switch resp.GetState() {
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

// takeReveal authenticates the first served invite by [agentdoc.TokenAgentInvite] and keeps it for every later answer; no
// invite is [ErrNoServedInvite] and a refused one is [ErrServedInvite]. Until a reveal is taken, the first reveal is checked
// against its commitment, and one that fails is [ErrBadReveal], which ends the run with no code. Every reveal after the taken
// one is ignored.
func (j *joiner) takeReveal(resp *agentv1.GetInviteResponse) error {
	if !j.checked {
		if resp.GetInvite() == nil {
			return ErrNoServedInvite
		}
		acct := j.tok.Account()
		inv, err := agentdoc.TokenAgentInvite(resp.GetInvite().GetPayload(), j.tok.InviteHash(), acct.Tenant, j.tok.InviteID())
		if err != nil {
			return fmt.Errorf("%w: %w", ErrServedInvite, err)
		}
		doc, _ := inv.Invite()
		if end := time.Unix(int64(doc.Expires), 0).Add(revealGrace); end.Before(j.deadline) { //nolint:gosec // G115: DecodeInvite holds expires to 2^53-1
			j.deadline = end
		}
		j.invite, j.checked = inv, true
	}
	reveals := resp.GetReveals()
	if j.shown || len(reveals) == 0 {
		return nil
	}
	first := reveals[0]
	if err := j.invite.CheckReveal(first.GetDevice(), first.GetReveal()); err != nil {
		return fmt.Errorf("%w: %w. Ask your owner for a new token", ErrBadReveal, err)
	}
	code, err := agentdoc.InviteCode(j.tok.Account().Tenant, j.tok.InviteID(), first.GetDevice(), j.agentKey, first.GetReveal())
	if err != nil {
		return err
	}
	j.shown = true
	if _, err := io.WriteString(j.in.Out, PairingLine(code, first.GetDevice())); err != nil {
		return fmt.Errorf("the pairing code could not be shown: %w", err)
	}
	return nil
}

func interrupted(err error) error { return fmt.Errorf("%w: %w", ErrWaitInterrupted, err) }

func (j *joiner) inviteState(ctx context.Context) (ownerv1.InviteState, error) {
	resp, err := j.getInvite(ctx)
	return resp.GetState(), err
}

func (j *joiner) getInvite(ctx context.Context) (*agentv1.GetInviteResponse, error) {
	j.stateCalls++
	ctx, cancel := context.WithTimeout(ctx, j.bounds.readTimeout)
	defer cancel()
	return coordinator.GetInvite(ctx, j.service, j.tok.Account().Tenant, j.read)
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
