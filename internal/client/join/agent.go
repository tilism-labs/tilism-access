package join

import (
	"bytes"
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
	// ErrBadAnswer is an answer of GetInvite that breaks the schema's rules ([coordinator.BadAnswer]), such as an invite over
	// its 4,096 bytes or an answer with no invite. The service serves the same answer again, so the run stops at the first.
	ErrBadAnswer = errors.New("the coordination service sent an answer that breaks the protocol, so this machine shows no code. Your owner's coordination service is at fault: ask your owner to check it")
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
	s, err := newSender(tok.tokenBody, in.Now, in.Sleep, in.bounds)
	if err != nil {
		return nil, err
	}
	return &joiner{sender: s, tok: tok, agentKey: agentKey, in: in, deadline: in.Now().Add(s.bounds.life)}, nil
}

func newSender(t tokenBody, now func() time.Time, pause func(ctx context.Context, d time.Duration) error, b bounds) (sender, error) {
	service, err := t.acct.Service()
	if err != nil {
		return sender{}, err
	}
	return sender{service: service, tenant: t.acct.Tenant, read: t.ReadSigner(now), call: t.CallSigner(now), bounds: b.orDefault(), pause: pause}, nil
}

func (j *joiner) wait(ctx context.Context) (Result, error) {
	if err := j.await(ctx); err != nil {
		return Result{}, err
	}
	version, hash := j.tok.Anchor()
	acct := j.tok.Account()
	return Result{Agent: j.tok.Agent(), Tenant: acct.Tenant, Service: j.service, AnchorVersion: version, AnchorHash: hash}, nil
}

// PairingLine is the line, with its newline, that shows the pairing code to the person at the machine: the code as
// [FormatCode] shows it, and device, the owner device where the owner types it.
func PairingLine(code, device string) string {
	return fmt.Sprintf("Your pairing code is %s. Type it on %s to approve this agent.\n", FormatCode(code), device)
}

// FormatCode is a pairing code as every joiner shows it: its first 4 characters, a hyphen and its last 4. A code of another
// length is shown as it is.
func FormatCode(code string) string {
	if len(code) != 8 {
		return code
	}
	return code[:4] + "-" + code[4:]
}

type joiner struct {
	sender
	tok      Token
	agentKey ssh.PublicKey
	in       JoinInput
	deadline time.Time
	invite   agentdoc.TokenInvite
	checked  bool
	shown    bool // a reveal was taken and its code shown, and no later reveal counts
}

// sender is 1 run's calls to the AgentService under a token's invite key, shared by the agent's and the new device's join.
// It signs only as the invite key.
type sender struct {
	service    *svc.Service
	tenant     string
	read, call coordinator.Signer
	bounds     bounds
	pause      func(ctx context.Context, d time.Duration) error
	sends      int
	stateCalls int
}

// JoinEnd is how the sends of 1 join ended. State is INVITE_STATE_JOINED only when the join stands, unless Settled is
// REFUSAL_WINDOW: the service refuses a join's window before it compares bytes, so JOINED then shows only that some join
// stands. Refused is the last send's refusal when no read followed it.
type JoinEnd struct {
	Refused ownerv1.Refusal
	State   ownerv1.InviteState
	Settled ownerv1.Refusal
}

// sendJoin sends entry until the service says that this machine's join stands, and returns nil then. Any other answer, a
// refused token included, is settled by reading the invite's state.
func (j *joiner) sendJoin(ctx context.Context, entry *commonv1.Entry) error {
	end, err := j.stand(ctx, entry, func(r ownerv1.Refusal) bool { return r == ownerv1.Refusal_REFUSAL_STALE })
	switch {
	case err != nil:
		return err
	case end.Refused != ownerv1.Refusal_REFUSAL_UNSPECIFIED:
		return refusal(end.Refused, j.sends > 1)
	}
	return settled(end.State)
}

// stand sends entry and, after every answer that does not say that the join stands, reads the invite's state, which tells
// whether an earlier send of the same bytes stood. A refusal that settles does not take ends the sends with no read.
func (s *sender) stand(ctx context.Context, entry *commonv1.Entry, settles func(ownerv1.Refusal) bool) (JoinEnd, error) {
	resp, err := s.sendWithRetries(ctx, entry)
	switch {
	case coordinator.Unauthenticated(err):
	case err != nil:
		return JoinEnd{}, fmt.Errorf("the join could not be sent: %w", err)
	default:
		verdict := resp.GetVerdict()
		stored := verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED || verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
		switch {
		case stored && resp.GetState() == ownerv1.InviteState_INVITE_STATE_JOINED:
			return JoinEnd{State: ownerv1.InviteState_INVITE_STATE_JOINED}, nil
		case verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && !settles(resp.GetRefusal()):
			return JoinEnd{Refused: resp.GetRefusal()}, nil
		}
	}
	settled := resp.GetRefusal()
	state, err := s.inviteState(ctx)
	switch {
	case coordinator.Unauthenticated(err):
		return JoinEnd{State: ownerv1.InviteState_INVITE_STATE_EXPIRED, Settled: settled}, nil
	case err != nil:
		return JoinEnd{Settled: settled}, fmt.Errorf("the invite's state could not be read: %w", err)
	}
	return JoinEnd{State: state, Settled: settled}, nil
}

// sendWithRetries sends the same bytes on every retry, up to [maxJoinCalls] calls 2 s apart, because other bytes after a
// stored join cancel the invite. Each send is held to [callTimeout], so the last starts well inside the coordinator's
// window for the join's ts.
func (s *sender) sendWithRetries(ctx context.Context, entry *commonv1.Entry) (*agentv1.JoinInviteResponse, error) {
	for call := 1; ; call++ {
		s.sends++
		resp, err := s.joinInvite(ctx, entry)
		if err == nil || ctx.Err() != nil || !coordinator.NoReply(err) || call == maxJoinCalls {
			return resp, err
		}
		if err := s.sleep(ctx, retryEvery); err != nil {
			return nil, err
		}
	}
}

func (s *sender) joinInvite(ctx context.Context, entry *commonv1.Entry) (*agentv1.JoinInviteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, s.bounds.sendTimeout)
	defer cancel()
	return coordinator.JoinInvite(ctx, s.service, s.tenant, s.call, entry)
}

// ErrServedDeviceInvite is an invite that [DeviceToken.ServedInvite] refuses: bytes that are not the token's
// INVITE_HASH, over the cap, or of another tenant or invite. It wraps that refusal.
var ErrServedDeviceInvite = errors.New("the coordination service served another invite than the one that this device token names, so nothing was joined. The coordination service is at fault, and running the join again reads the same invite: make a new device invite on the inviting device")

// DeviceCalls is the new device's calls to the AgentService under its device token's invite key, with the agent's retries
// and bounds, and its wait ([DeviceCalls.Wait]). It never signs or makes a join, which the caller records first so that
// every run sends the same bytes.
type DeviceCalls struct {
	sender
	tok DeviceToken
	now func() time.Time
}

// NewDeviceCalls dates its tokens and the wait by now, and pause, time itself when nil, is the wait between 2 reads. A copy
// of tok is kept, so the caller's [DeviceToken.Forget] clears its secret too.
func NewDeviceCalls(tok DeviceToken, now func() time.Time, pause func(ctx context.Context, d time.Duration) error) (*DeviceCalls, error) {
	s, err := newSender(tok.tokenBody, now, pause, bounds{})
	if err != nil {
		return nil, err
	}
	return &DeviceCalls{sender: s, tok: tok, now: now}, nil
}

// ReadInvite is 1 read of GetInvite: the served invite, held to the token before anything of it is read
// ([DeviceCalls.readServed]), and its state. A refused invite key is INVITE_STATE_EXPIRED with no invite, and an invite that
// the token refuses is [ErrServedDeviceInvite].
func (c *DeviceCalls) ReadInvite(ctx context.Context) (agentdoc.DeviceInvite, ownerv1.InviteState, error) {
	resp, inv, err := c.readServed(ctx)
	switch {
	case coordinator.Unauthenticated(err):
		return agentdoc.DeviceInvite{}, ownerv1.InviteState_INVITE_STATE_EXPIRED, nil
	case errors.Is(err, ErrServedDeviceInvite):
		return agentdoc.DeviceInvite{}, 0, err
	case err != nil:
		return agentdoc.DeviceInvite{}, 0, fmt.Errorf("the invite could not be read, so nothing was joined: %w", err)
	}
	doc, _ := inv.DeviceInvite()
	return doc, resp.GetState(), nil
}

// DeviceWait is how [DeviceCalls.Wait] ended. State is INVITE_STATE_APPROVED, INVITE_STATE_CANCELLED or INVITE_STATE_EXPIRED
// for an invite that left the waiting states, Device and Nonce are the reveal taken, and Refused is a first reveal that failed
// its commitment. At most 1 of State, Device and Refused is set.
type DeviceWait struct {
	State   ownerv1.InviteState
	Device  string
	Nonce   []byte
	Refused error
}

// Wait reads GetInvite every 5 s and starts no read at or after until, so a later reveal is never taken. With reveal set it
// ends at the first answer that holds a reveal, and a run that took one passes reveal false so it never takes another. A read
// that fails ends the wait with its error.
func (c *DeviceCalls) Wait(ctx context.Context, until time.Time, reveal bool) (DeviceWait, error) {
	for first := true; c.stateCalls < c.bounds.maxStateCalls; first = false {
		left := until.Sub(c.now())
		if left <= 0 {
			break
		}
		if !first {
			if err := c.sleep(ctx, min(pollEvery, left)); err != nil {
				return DeviceWait{}, err
			}
			if !c.now().Before(until) {
				break
			}
		}
		w, done, err := c.readWait(ctx, reveal)
		if err != nil || done {
			return w, err
		}
	}
	return DeviceWait{}, nil
}

func (c *DeviceCalls) readWait(ctx context.Context, reveal bool) (w DeviceWait, done bool, err error) {
	resp, inv, err := c.readServed(ctx)
	switch {
	case coordinator.Unauthenticated(err):
		return DeviceWait{State: ownerv1.InviteState_INVITE_STATE_EXPIRED}, true, nil
	case errors.Is(err, ErrServedDeviceInvite):
		return DeviceWait{}, false, err
	case err != nil:
		return DeviceWait{}, false, fmt.Errorf("the invite could not be read while this device waited: %w", err)
	}
	//nolint:exhaustive // OPEN and JOINED are the states in which a join waits, and the wire's check refuses UNSPECIFIED
	switch state := resp.GetState(); state {
	case ownerv1.InviteState_INVITE_STATE_APPROVED, ownerv1.InviteState_INVITE_STATE_CANCELLED, ownerv1.InviteState_INVITE_STATE_EXPIRED:
		return DeviceWait{State: state}, true, nil
	}
	if !reveal {
		return DeviceWait{}, false, nil
	}
	taken, err := firstReveal(inv, resp.GetReveals())
	switch {
	case err != nil:
		//nolint:nilerr // a reveal that misses its commit is the end reveal-refused, which the wait reports as its result, not a failed read
		return DeviceWait{Refused: err}, true, nil
	case taken == nil:
		return DeviceWait{}, false, nil
	}
	return DeviceWait{Device: taken.GetDevice(), Nonce: bytes.Clone(taken.GetReveal())}, true, nil
}

// readServed is 1 read of GetInvite whose invite is held to the token by [DeviceToken.ServedInvite] before anything of the
// answer is read. A refused invite is [ErrServedDeviceInvite], and a failed read is the call's error, unwrapped, so the
// caller tells a refused invite key ([coordinator.Unauthenticated]) apart.
func (c *DeviceCalls) readServed(ctx context.Context) (*agentv1.GetInviteResponse, agentdoc.TokenInvite, error) {
	resp, err := c.getInvite(ctx)
	if err != nil {
		return nil, agentdoc.TokenInvite{}, err
	}
	inv, err := c.tok.ServedInvite(resp.GetInvite().GetPayload())
	if err != nil {
		return nil, agentdoc.TokenInvite{}, fmt.Errorf("%w: %w", ErrServedDeviceInvite, err)
	}
	return resp, inv, nil
}

// SendJoin sends entry, the join that the caller recorded, until it stands. A REFUSAL_WINDOW is settled by a read of the
// invite as REFUSAL_STALE is, because a rerun sends bytes whose `ts` an earlier run fixed.
func (c *DeviceCalls) SendJoin(ctx context.Context, entry *commonv1.Entry) (JoinEnd, error) {
	return c.stand(ctx, entry, func(r ownerv1.Refusal) bool {
		return r == ownerv1.Refusal_REFUSAL_STALE || r == ownerv1.Refusal_REFUSAL_WINDOW
	})
}

// ErrProofRefused is a role swap's proof that the service did not store: it holds another proof of this invite already, or the
// invite no longer waits for one. The first proof stands, so no rerun changes it.
var ErrProofRefused = errors.New("the coordination service holds another proof for this invite, or the invite no longer waits for one, so this device's proof was not stored. Cancel the invite on the inviting device and invite again")

// SendProof sends this device's proof of the role swap once with ProveInvite. A stored proof or a duplicate of the same bytes
// is nil, a refusal is [ErrProofRefused], and a failed call is its error, which a rerun sends again with the same bytes.
func (c *DeviceCalls) SendProof(ctx context.Context, proof [32]byte) error {
	ctx, cancel := context.WithTimeout(ctx, c.bounds.sendTimeout)
	defer cancel()
	resp, err := coordinator.ProveInvite(ctx, c.service, c.tenant, c.tok.ProveSigner(c.now), proof[:])
	if err != nil {
		return err
	}
	switch resp.GetVerdict() {
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return nil
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return fmt.Errorf("%w (%s)", ErrProofRefused, resp.GetRefusal())
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_UNSPECIFIED:
	}
	return fmt.Errorf("the coordination service answered this device's proof with the verdict %s, which breaks the protocol, so the proof may not be stored. Run the same command again", resp.GetVerdict())
}

// settled is the agent's end of a join by the invite's state after the sends: nil only when the invite is joined, which
// means this machine's own join stood.
func settled(state ownerv1.InviteState) error {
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
		//nolint:exhaustive // APPROVED has returned above, and every other state is an owner who has not decided yet
		switch resp.GetState() {
		case ownerv1.InviteState_INVITE_STATE_CANCELLED:
			return ErrCancelled
		case ownerv1.InviteState_INVITE_STATE_EXPIRED:
			return ErrTokenExpired
		}
	}
	if lastErr != nil {
		return fmt.Errorf("%w (the last read failed: %w)", ErrStateUnread, lastErr)
	}
	return ErrNotDecided
}

// takeReveal authenticates the first served invite by [agentdoc.TokenAgentInvite] and keeps it for every later answer; a
// refused one is [ErrServedInvite]. Until a reveal is taken, the first reveal is checked ([firstReveal]), and one that fails
// is [ErrBadReveal], which ends the run with no code. Every reveal after the taken one is ignored.
func (j *joiner) takeReveal(resp *agentv1.GetInviteResponse) error {
	if !j.checked {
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
	if j.shown {
		return nil
	}
	first, err := firstReveal(j.invite, resp.GetReveals())
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w. Ask your owner for a new token", ErrBadReveal, err)
	case first == nil:
		return nil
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

// firstReveal is the first of reveals, in the service's order, once [agentdoc.TokenInvite.CheckReveal] has held it to inv's
// commitment, and nil when there are none. No reveal after a failing first one is looked at, so a service can't have a joiner
// try its reveals in turn.
func firstReveal(inv agentdoc.TokenInvite, reveals []*ownerv1.InviteReveal) (*ownerv1.InviteReveal, error) {
	if len(reveals) == 0 {
		return nil, nil
	}
	first := reveals[0]
	if err := inv.CheckReveal(first.GetDevice(), first.GetReveal()); err != nil {
		return nil, err
	}
	return first, nil
}

func interrupted(err error) error { return fmt.Errorf("%w: %w", ErrWaitInterrupted, err) }

func (s *sender) inviteState(ctx context.Context) (ownerv1.InviteState, error) {
	resp, err := s.getInvite(ctx)
	return resp.GetState(), err
}

func (s *sender) getInvite(ctx context.Context) (*agentv1.GetInviteResponse, error) {
	s.stateCalls++
	ctx, cancel := context.WithTimeout(ctx, s.bounds.readTimeout)
	defer cancel()
	return coordinator.GetInvite(ctx, s.service, s.tenant, s.read)
}

func (s *sender) sleep(ctx context.Context, d time.Duration) error {
	if s.pause != nil {
		return s.pause(ctx, d)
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
