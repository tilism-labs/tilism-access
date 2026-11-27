package publish

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// waitGap is the least time between the starts of 2 WaitInvite calls, so that a service that answers at once is not
	// asked more than once a second.
	waitGap = time.Second
	// waitGrace is how long past the invite's expires the wait goes on, on this device's clock, so that the service's last
	// hold has ended and its answer can say EXPIRED.
	waitGrace = 30 * time.Second
	// closeLife is the longest that [Approval.Close] spends on the cancel, so that a service that does not answer can't hold
	// the end of a command.
	closeLife = 30 * time.Second
	// maxCodeLine is the most bytes of the owner's answer to the pairing code's question that are kept. The code is 8
	// characters, or 9 with its hyphen, so a longer line is a typo, which is not counted.
	maxCodeLine = 64
	// inviteRowsMax is the most invite rows that the service keeps for a tenant, so 1 page of [ownerv1.MaxPage] holds all of
	// them, and a page with a next is a service that is not one.
	inviteRowsMax = 16
)

var (
	// ErrOpenInvite is an invite for the same agent name that is open, which the owner chose to keep. Any owner device can
	// approve it until it ends, so the next steps are to approve it or to cancel it.
	ErrOpenInvite = errors.New("an invite for that agent is open, and you chose to keep it")
	// ErrOtherOpenInvite is a tenant that holds more than 1 open invite for the agent's name, or none that is the 1 this run
	// approves, so this device can't tell which invite the owner means. The pairing code was not asked for.
	ErrOtherOpenInvite = errors.New("the coordination service does not list exactly 1 open invite for that agent, the one that this run approves, so this device can't tell which agent the code is for. Run tilism agent add again, answer y to cancel the open invites, and give the agent the new token")
	// ErrNoOpenInvite is `agent approve` for a name that the tenant holds no open invite for, so there is nothing to approve.
	ErrNoOpenInvite = errors.New("the coordination service lists no open invite")
	// ErrOpenInvites is `agent approve` for a name that the tenant holds more than 1 open invite for, so this device can't tell
	// which agent the owner means and opens none.
	ErrOpenInvites = errors.New("the coordination service lists more than 1 open invite, so this device can't tell which one you mean and opened none")
	// ErrApprovedCancelled is an invite that was approved and is cancelled now, which the service says when the join token was
	// used twice.
	ErrApprovedCancelled = errors.New("the invite that this key came from was cancelled")

	// errOtherDeviceFirst is an invite whose first stored reveal is another device's, so that the agent shows that device's
	// code and this device approves nothing ([Approval.firstRevealIs]).
	errOtherDeviceFirst = errors.New("another device of yours revealed first")

	errNoInvitePolicy = errors.New("this device follows no published policy, and an invite names an agent that your policy will hold. Run tilism publish first")
	errNoCode         = errors.New("no pairing code was typed, so nothing was approved")
)

// Approval is the owner's approval of 1 open invite for an agent, from the wait for its join to the publish that adds the
// agent's key. The caller defers [Approval.Close], and it is not safe for use by 2 goroutines.
type Approval struct {
	p     Publisher
	paths localstate.Paths
	state keys.State
	sess  inviteSession
	name  string
	id    string
	want  join.Want
	// expires is when the invite stops working, on this device's clock. Until the join verifies it is held to
	// [agentdoc.MaxInviteLife] from the start, which bounds only the wait for the join.
	expires time.Time
	head    policydoc.Parsed
	v       sigdoc.Verifier
	in      *bufio.Reader // the owner's answers, read 1 byte at a time so that the question after a question reads its own line
	ended   bool
	// cancelOnClose is an end after which no device may approve the invite, which [Approval.Close] cancels with the reason
	// OWNER: a join that does not verify, a seal that fails its form, and a matched code whose publish the owner declined.
	// Every other end leaves the invite open, because another run or device of the owner may still approve it.
	cancelOnClose bool
}

// InviteRun is `agent add`'s run: it makes 1 agent's invite, holds the invite secret in this process until the token is
// printed, and approves the invite through its [Approval]. The caller defers [Approval.Close].
type InviteRun struct {
	*Approval
	pending *join.Pending
	token   join.Token
}

type inviteSession struct {
	service *svc.Service
	tenant  string
	read    coordinator.Signer
	call    coordinator.Signer
}

// InviteAgent makes the invite of the agent called name, seals it and sends it to the coordination service. Every refusal, such
// as a name that is no agent's ([UsageError]) or a run with no terminal ([ErrNeedsTerminal]), comes before an admin key signs
// the invite, the 1 touch of the run. After a transport error it sends the same request again, with no second signature and no
// second seal.
func (p Publisher) InviteAgent(ctx context.Context, name string) (*InviteRun, error) {
	a, err := p.newApproval(name, "an invite asks you for the agent's pairing code", "tilism agent add")
	if err != nil {
		return nil, err
	}
	r := &InviteRun{Approval: a}
	var signed *commonv1.Signed
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		signed, err = r.begin(ctx, paths, s)
		return err
	})
	if err != nil {
		r.pending.Forget()
		return nil, err
	}
	if lost, err := r.create(ctx, signed); err != nil {
		if lost {
			// The invite may have been stored with its answer lost, and no token was printed, so the cancel is best effort. It
			// is [Approval.Close]'s, which runs on its own life, because ctx is likely dead by now.
			r.cancelOnClose = true
			_ = r.Close()
			err = fmt.Errorf("%w. If the coordination service stored the invite, it ends at %s", err, hhmm(r.pending.Expires()))
		}
		r.pending.Forget()
		return nil, err
	}
	return r, nil
}

// newApproval refuses, before anything is read, a name that is no agent's ([UsageError]) and a run with no terminal
// ([ErrNeedsTerminal]), because the owner is asked for a code.
func (p Publisher) newApproval(name, why, command string) (*Approval, error) {
	if !policydoc.ValidAgentName(name) {
		return nil, &UsageError{fmt.Errorf("%s is not an agent name", canon.Quote([]byte(name)))}
	}
	if err := p.needTerminal(why, command+" "+canon.ShellWord(name)); err != nil {
		return nil, err
	}
	return &Approval{p: p, name: name, in: bufio.NewReader(byteReader{p.Admin.In})}, nil
}

// open runs under the owner lock before any invite is read: it refuses a device with no published policy or a policy.yaml or
// head that has the agent already, and checks this device's seal key ([keys.Admin.CheckHelperSealKey]). The check comes
// before any invite is touched, because a device that can't open its own entry of a seal makes and approves no invite.
func (a *Approval) open(ctx context.Context, paths localstate.Paths, s *keys.State) error {
	service, err := s.Service()
	if err != nil {
		return err
	}
	switch later, err := laterState(*s); {
	case err != nil:
		return err
	case !later:
		return errNoInvitePolicy
	}
	a.paths = paths
	if err := a.refuseTakenName(); err != nil {
		return err
	}
	read, err := a.p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	if a.head, a.v, err = a.p.FollowHead(ctx, paths, service, s, read.Read); err != nil {
		return err
	}
	// policy.yaml is this device's file and nothing follows a head into it, so another device's publish of the agent is
	// seen only here, before the service's listing is asked about the name.
	if _, held := a.head.Doc().Agents.Get(a.name); held {
		return fmt.Errorf("the policy that this device follows holds that agent already, so nothing was signed or asked: %w", a.agentExists())
	}
	if _, err := a.p.Admin.CheckHelperSealKey(ctx, *s, a.head.Doc()); err != nil {
		return err
	}
	a.state = *s
	a.sess = inviteSession{service: service, tenant: s.Tenant, read: read.Read, call: read.Call}
	return nil
}

// openApproval refuses what [Publisher.newApproval] and [Approval.open] refuse, and then a tenant that does not list exactly 1
// open invite for name: none is [ErrNoOpenInvite], and more than 1 is [ErrOpenInvites]. Nothing of the invite is trusted: its
// join is verified under this device's own head and tenant.
func (p Publisher) openApproval(ctx context.Context, name string) (*Approval, error) {
	a, err := p.newApproval(name, "approving an invite asks you for the agent's pairing code", "tilism agent approve")
	if err != nil {
		return nil, err
	}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	rows, err := a.sess.openRows(ctx, name)
	switch {
	case err != nil:
		return nil, err
	case len(rows) == 0:
		return nil, fmt.Errorf("%w for %s. Run tilism agent add %[2]s to make one", ErrNoOpenInvite, canon.ShellWord(name))
	case len(rows) > 1:
		return nil, fmt.Errorf("%w: %d for %s. Run tilism agent add %[3]s, answer y to cancel each, and give the agent the new token", ErrOpenInvites, len(rows), canon.ShellWord(name))
	}
	listed := time.Unix(int64(rows[0].GetExpires()), 0) //nolint:gosec // G115: the wire client holds expires to 2^53-1
	a.id = rows[0].GetInviteId()
	a.want = join.Want{Tenant: a.sess.tenant, InviteID: a.id, Agent: name}
	a.expires = earliest(listed, p.Admin.Now().Add(agentdoc.MaxInviteLife*time.Second))
	return a, nil
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// begin is the part of [Publisher.InviteAgent] that holds the owner lock: after [Approval.open], it settles the open invites
// for the name, makes and seals the invite over the head that open followed, which the token anchors, and has an admin key
// sign it.
func (r *InviteRun) begin(ctx context.Context, paths localstate.Paths, s *keys.State) (*commonv1.Signed, error) {
	p := r.p
	if err := r.open(ctx, paths, s); err != nil {
		return nil, err
	}
	acct, err := keys.AccountOf(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return nil, fmt.Errorf("a join token can't name this account: %w", err)
	}
	if err := r.settleOpenInvites(ctx); err != nil {
		return nil, err
	}
	if r.pending, err = join.NewInvite(rand.Reader, p.Admin.Now(), s.Tenant, r.name, r.head); err != nil {
		return nil, err
	}
	if r.token, err = r.pending.Token(acct); err != nil {
		return nil, err
	}
	r.id, r.want, r.expires = r.token.InviteID(), r.pending.Want(), r.pending.Expires()
	g, err := p.Admin.SigningGate(ctx, *s)
	if err != nil {
		return nil, err
	}
	doc := r.pending.Document()
	if err := g.Register(agentdoc.NamespaceInvite, doc); err != nil {
		return nil, err
	}
	say(p.Admin.Err, "Touch your key to sign the invite for %s.\n", r.name)
	sig, err := sshsig.Sign(g, agentdoc.NamespaceInvite, doc)
	if err != nil {
		return nil, fmt.Errorf("signing the invite: %w", err)
	}
	return &commonv1.Signed{Payload: doc, Sig: sig}, nil
}

// refuseTakenName is [policy.ErrAgentExists] for a policy.yaml that has the agent already, decided before any signature
// so that no touch is wasted on a key that [policy.AddAgent] then refuses. A policy.yaml that can't be read, or that
// has a finding, is refused too.
func (r *Approval) refuseTakenName() error {
	file := filepath.Join(r.paths.Owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return fmt.Errorf("%s could not be read, so nothing was signed: %w", file, err)
	}
	taken, err := policy.AgentNamed(data, r.name)
	switch {
	case err != nil:
		return fmt.Errorf("%s could not be checked for the agent %s, so nothing was signed: %w", file, r.name, err)
	case taken:
		return r.agentExists()
	}
	return nil
}

func (r *Approval) agentExists() error {
	return fmt.Errorf("%w: %s. Run tilism agent revoke %s first to give it a new key", policy.ErrAgentExists, r.name, r.name)
}

// settleOpenInvites asks the owner about each open or joined invite for the agent's name and cancels it on a yes, because a
// second open invite for the name would make every approval of either refuse. A no is [ErrOpenInvite].
func (r *InviteRun) settleOpenInvites(ctx context.Context) error {
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return err
	}
	for _, row := range rows {
		until := time.Unix(int64(row.GetExpires()), 0) //nolint:gosec // G115: the wire client holds expires to 2^53-1
		yes, err := r.p.Admin.Confirm(r.in, fmt.Sprintf("An invite for %s is open until %s, and tilism agent approve %s approves it on any of your devices. Cancel it and make a new one?", r.name, hhmm(until), canon.ShellWord(r.name)))
		switch {
		case err != nil:
			return err
		case !yes:
			return fmt.Errorf("%w. Run tilism agent approve %s on any of your devices to approve it, or tilism agent add %[2]s again and answer y to cancel it", ErrOpenInvite, canon.ShellWord(r.name))
		}
		state, err := r.sess.cancel(ctx, row.GetInviteId(), ownerv1.CancelReason_CANCEL_REASON_OWNER)
		switch {
		case err != nil:
			return fmt.Errorf("the open invite for %s could not be cancelled: %w", r.name, err)
		case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
			return fmt.Errorf("the open invite for %s was approved already, so your policy holds its key. Run tilism agent revoke %s if you don't want it", r.name, r.name)
		}
	}
	return nil
}

// create sends the invite and its seal, and the same request again once after a transport error, so that a lost answer costs
// no second signature and no second seal. lost is that the service may hold the invite although the run has no answer that
// says so.
func (r *InviteRun) create(ctx context.Context, signed *commonv1.Signed) (lost bool, err error) {
	req := &ownerv1.CreateInviteRequest{Invite: signed, Seal: r.pending.Seal()}
	resp, err := coordinator.CreateInvite(ctx, r.sess.service, r.sess.tenant, r.sess.call, req)
	// A call that got no answer is sent again once with the same bytes, while this run's own context is still good.
	if ctx.Err() == nil && coordinator.NoReply(err) {
		resp, err = coordinator.CreateInvite(ctx, r.sess.service, r.sess.tenant, r.sess.call, req)
	}
	switch {
	case coordinator.Unauthenticated(err):
		return false, coordinator.RefusedToken("the invite's upload", "The invite is not kept", err)
	case err != nil:
		return true, fmt.Errorf("the invite could not be sent: %w", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return false, refusedInvite(resp.GetRefusal())
	case resp.GetInviteId() != r.id:
		return false, errors.New("the coordination service stored the invite under another ID than this device made")
	}
	return false, nil
}

var refusalAdvice = map[ownerv1.Refusal]string{
	ownerv1.Refusal_REFUSAL_WINDOW:        "its time is too far from the time on this device. Check this device's clock",
	ownerv1.Refusal_REFUSAL_CAP:           "it holds 16 invites, which is all that it keeps, and the oldest ends within the hour. Try again later",
	ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY: "the key that signed the invite is not an admin key of the policy that it holds. Run tilism publish, and then tilism agent add again",
}

func refusedInvite(why ownerv1.Refusal) error {
	if advice, ok := refusalAdvice[why]; ok {
		return fmt.Errorf("the coordination service refused the invite because %s", advice)
	}
	return fmt.Errorf("the coordination service refused the invite: %s", why)
}

// Token is the join token for the owner to carry to the agent's machine, once. It holds the invite secret, so
// [Publisher.AddAgent] prints it once, keeps it nowhere else, and clears its secret once it is printed.
func (r *InviteRun) Token() join.Token { return r.token }

// AwaitJoin waits, with no lock, for the agent's join to reach the invite and approves it, returning the [join.Matched] that
// only a code that matched makes. Seal and the [join.MaxMisses]th differing code cancel the invite with the reason MISMATCH,
// and most other ends leave it open for another run or device to approve. No refusal names the code, which is never shown or
// written.
func (r *Approval) AwaitJoin(ctx context.Context) (join.Matched, error) {
	stored, err := r.waitJoined(ctx)
	if err != nil {
		return join.Matched{}, err
	}
	joined, err := r.verify(ctx, stored)
	if err != nil {
		return join.Matched{}, err
	}
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return join.Matched{}, err
	}
	if len(rows) != 1 || rows[0].GetInviteId() != r.id {
		return join.Matched{}, ErrOtherOpenInvite
	}
	if !r.p.Admin.Now().Before(r.expires) {
		return join.Matched{}, join.ErrExpired
	}
	expected, pins, err := r.reveal(ctx, stored, joined)
	if err != nil {
		return join.Matched{}, err
	}
	return r.askCode(ctx, expected, pins)
}

// verify is step 2 of [Approval.AwaitJoin] under the head that the run holds. Only a join that does not verify
// ([join.ErrBadJoin]) is cancelled, by [Approval.Close], after it is kept in the invite's record, because only an attack or a
// bug makes one.
func (r *Approval) verify(ctx context.Context, stored *ownerv1.StoredInvite) (*join.Joined, error) {
	joined, err := r.want.Verify(ctx, r.v, policydoc.NamespaceKeys(r.head.Doc()), stored, r.p.Admin.Now())
	switch {
	case errors.Is(err, join.ErrExpired):
		return nil, err
	case errors.Is(err, join.ErrUnsealed):
		return nil, fmt.Errorf("%w. Run tilism agent add %s again, answer y to cancel it, and give the agent the new token", err, canon.ShellWord(r.name))
	case err != nil:
		refused := fmt.Errorf("the join that the coordination service served is not one that this device will approve, so nothing was asked: %w", err)
		if !errors.Is(err, join.ErrBadJoin) {
			return nil, refused
		}
		r.cancelOnClose = true
		return nil, r.recordedOpening(refused)
	}
	r.expires = joined.Expires()
	return joined, nil
}

// reveal opens this device's entry of the seal, pins the join, sends the reveal, and returns the code that the owner must
// type and the pins that count the tries. The reveal nonce is cleared when it returns, and it is never written.
func (r *Approval) reveal(ctx context.Context, stored *ownerv1.StoredInvite, joined *join.Joined) (*join.Expected, *join.Pins, error) {
	pins, err := join.OpenPins(r.paths.Owner, r.p.Admin.Now())
	if err != nil {
		return nil, nil, err
	}
	nonce, device, joined, err := r.openOwn(ctx, stored, joined, pins)
	if err != nil {
		return nil, nil, err
	}
	defer clear(nonce)
	switch err := pins.Pin(r.id, joined.Document(), r.expires); {
	case errors.Is(err, join.ErrPinned):
		return nil, nil, r.recorded(pins, fmt.Errorf("%w, so it reveals nothing for the join that the coordination service serves now", err))
	case err != nil:
		return nil, nil, err
	}
	switch misses, err := pins.Misses(r.id); {
	case err != nil:
		return nil, nil, err
	case misses >= join.MaxMisses:
		return nil, nil, r.cancelAfter(ctx, fmt.Errorf("%w. An earlier run on this device counted %d codes that differed and asks for no more", join.ErrMismatch, join.MaxMisses))
	}
	resp, err := coordinator.RevealInvite(ctx, r.sess.service, r.sess.tenant, r.sess.call, r.id, device, nonce)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, nil, coordinator.RefusedToken("the reveal", "Nothing was asked", err)
	case err != nil:
		return nil, nil, fmt.Errorf("this device's reveal could not be sent, so nothing was asked: %w", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && resp.GetRefusal() == ownerv1.Refusal_REFUSAL_STALE:
		return nil, nil, errors.New("the coordination service took no reveal, because the invite is no longer joined. Run tilism agent add " + canon.ShellWord(r.name) + " again for a new one if the agent did not join")
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return nil, nil, fmt.Errorf("the coordination service refused this device's reveal (%s), so nothing was asked", resp.GetRefusal())
	}
	if err := r.firstRevealIs(ctx, device, joined, pins); err != nil {
		return nil, nil, err
	}
	expected, err := joined.Expect(device, nonce)
	if err != nil {
		return nil, nil, err
	}
	return expected, pins, nil
}

// openOwn opens this device's own entry of the seal under the head that the run holds. Seal cancels the invite with the reason MISMATCH and is kept in the invite's record in pins,
// because neither a typo nor a moved head makes one. Chain follows the head once and opens again, and Chain, Scope and this device's own failures cancel nothing.
func (r *Approval) openOwn(ctx context.Context, stored *ownerv1.StoredInvite, joined *join.Joined, pins *join.Pins) (nonce []byte, device string, _ *join.Joined, err error) {
	seal, err := agentdoc.DecodeSeal(joined.Seal())
	if err != nil {
		r.cancelOnClose = true
		return nil, "", nil, r.recorded(pins, fmt.Errorf("the coordination service served the invite with a seal that no tilism makes, so this device reveals nothing and asks for no code: %w", err))
	}
	for followed := false; ; followed = true {
		head := r.head.Doc()
		if device, err = r.state.InviteDevice(head); err != nil {
			return nil, "", nil, err
		}
		nonce, err = r.p.Admin.OpenOwnSeal(ctx, r.paths.Owner, r.state, joined.Invite(), head, joined.Seal())
		switch {
		case err == nil:
			return nonce, device, joined, nil
		case errors.Is(err, agentdoc.ErrSeal):
			err = r.recorded(pins, fmt.Errorf("this device's part of the invite's seal does not open to the code that the invite commits to, so it reveals nothing and asks for no code: %w", err))
			return nil, "", nil, r.cancelAfter(ctx, err)
		case errors.Is(err, bundle.ErrChain) && !followed && seal.Version > head.Version:
			if err := r.followNewerHead(ctx); err != nil {
				return nil, "", nil, err
			}
			if joined, err = r.verify(ctx, stored); err != nil {
				return nil, "", nil, err
			}
		case errors.Is(err, bundle.ErrChain), errors.Is(err, bundle.ErrScope):
			return nil, "", nil, fmt.Errorf("this device can't open its part of the invite's seal, so it reveals nothing and asks for no code: %w. Approve it on a device that the seal names, or run tilism agent add %s again, answer y to cancel it, and give the agent the new token", err, canon.ShellWord(r.name))
		default:
			return nil, "", nil, fmt.Errorf("this device's part of the invite's seal could not be opened, so nothing was asked: %w", err)
		}
	}
}

func (r *Approval) recorded(pins *join.Pins, cause error) error {
	path, err := pins.Record(r.id, r.p.Admin.Now(), cause)
	if err != nil {
		return errors.Join(cause, err)
	}
	return fmt.Errorf("%w. The invite's record is %s", cause, path)
}

// recordedOpening is [Approval.recorded] for a refusal that comes before this run has opened the pin store. A store that
// can't be opened is joined to cause, which stands either way.
func (r *Approval) recordedOpening(cause error) error {
	pins, err := join.OpenPins(r.paths.Owner, r.p.Admin.Now())
	if err != nil {
		return errors.Join(cause, err)
	}
	return r.recorded(pins, cause)
}

// followNewerHead is [Approval.followHeld] under the owner lock, for a run that holds none.
func (r *Approval) followNewerHead(ctx context.Context) error {
	return r.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		head, v, err := r.p.FollowHead(ctx, paths, r.sess.service, s, r.sess.read)
		if err != nil {
			return err
		}
		r.head, r.v, r.state = head, v, *s
		return nil
	})
}

// firstRevealIs holds the invite's first stored reveal to device, because the agent shows the code of the first reveal that
// the service stored. Another device's first cancels nothing, and is named only when its nonce meets that device's commit in
// the verified invite of joined. A first reveal that misses is one that no device of the head sealed, so it is kept in the
// invite's record in pins.
func (r *Approval) firstRevealIs(ctx context.Context, device string, joined *join.Joined, pins *join.Pins) error {
	stored, err := coordinator.OwnerGetInvite(ctx, r.sess.service, r.sess.tenant, r.sess.read, r.id)
	if err != nil {
		return fmt.Errorf("the invite could not be read after this device's reveal, so nothing was asked: %w", err)
	}
	reveals := stored.GetReveals()
	if len(reveals) == 0 {
		return errors.New("the coordination service took this device's reveal and lists no reveal for the invite, so nothing was asked")
	}
	first := reveals[0]
	if first.GetDevice() == device {
		return nil
	}
	if err := joined.Invite().CheckReveal(first.GetDevice(), first.GetReveal()); err != nil {
		return r.recorded(pins, fmt.Errorf("the coordination service lists first a reveal that no device of yours sealed, so the agent shows no code and nothing was asked: %w. Run tilism agent add %s again, answer y to cancel it, and give the agent the new token", err, canon.ShellWord(r.name)))
	}
	return fmt.Errorf("%w: the agent shows the pairing code of %q, whose reveal came first, so run tilism agent approve %[3]s on %[2]q until %[4]s and not here, or run tilism agent add %[3]s again, answer y to cancel it, and give the agent the new token", errOtherDeviceFirst, first.GetDevice(), canon.ShellWord(r.name), hhmm(r.expires))
}

// askCode asks for the code until the owner types it. A match cancels nothing, and any other end leaves the invite open, a
// decline in the helper's own window included, because that comes back as a helper error that a failure also gives.
func (r *Approval) askCode(ctx context.Context, expected *join.Expected, pins *join.Pins) (join.Matched, error) {
	defer expected.Forget()
	for {
		if !r.p.Admin.Now().Before(r.expires) {
			return join.Matched{}, join.ErrExpired
		}
		say(r.p.Admin.Err, "Type the pairing code that tilism shows on the agent's machine: ")
		typed, err := readCodeLine(r.in)
		if err != nil {
			return join.Matched{}, err
		}
		m, err := expected.Match(typed, r.p.Admin.Now())
		switch {
		case errors.Is(err, agentdoc.ErrTypo):
			say(r.p.Admin.Err, "That is not a pairing code, which is 8 letters and digits with a hyphen in the middle or none. It is not counted, so type it again.\n")
		case errors.Is(err, join.ErrMismatch):
			n, err := pins.Miss(r.id)
			switch {
			case err != nil:
				return join.Matched{}, fmt.Errorf("the code that was typed could not be counted, so nothing was approved: %w", err)
			case n >= join.MaxMisses:
				return join.Matched{}, r.cancelAfter(ctx, join.ErrMismatch)
			}
			say(r.p.Admin.Err, "That is not the code that the agent's machine shows. This device takes %d more before it cancels the invite.\n", join.MaxMisses-n)
		case err != nil:
			return join.Matched{}, err
		default:
			return m, nil
		}
	}
}

func (r *Approval) waitJoined(ctx context.Context) (*ownerv1.StoredInvite, error) {
	deadline := r.expires.Add(waitGrace)
	was := ownerv1.InviteState_INVITE_STATE_OPEN
	for {
		started := r.p.Admin.Now()
		if !started.Before(deadline) {
			return nil, join.ErrExpired
		}
		stored, err := coordinator.WaitInvite(ctx, r.sess.service, r.sess.tenant, r.sess.read, r.id, &was)
		switch {
		case coordinator.Unauthenticated(err):
			return nil, coordinator.RefusedToken("the wait for the join", "The invite stays open until it ends", err)
		case err != nil:
			return nil, fmt.Errorf("the coordination service could not be asked whether the agent has joined: %w", err)
		}
		state := stored.GetState()
		//nolint:exhaustive // OPEN keeps waiting, and the wire client refuses an unspecified state
		switch state {
		case ownerv1.InviteState_INVITE_STATE_JOINED:
			return stored, nil
		case ownerv1.InviteState_INVITE_STATE_CANCELLED:
			r.ended = true
			return nil, fmt.Errorf("the invite is cancelled. Either its token was used twice, or you cancelled it, for example by running tilism agent add %[1]s in another terminal. Run tilism agent add %[1]s again and give the agent the new token", canon.ShellWord(r.name))
		case ownerv1.InviteState_INVITE_STATE_EXPIRED:
			r.ended = true
			return nil, join.ErrExpired
		case ownerv1.InviteState_INVITE_STATE_APPROVED:
			return nil, fmt.Errorf("the coordination service shows the invite approved, though this device has not approved it. Another of your devices may have, which is the usual reason. If none did, your policy may hold a key for %[1]s that you did not add: check that the key of %[1]s in your policy is the agent's own, and run tilism agent revoke %[1]s if it is not", r.name)
		}
		was = state
		if err := pause(ctx, waitGap-r.p.Admin.Now().Sub(started)); err != nil {
			return nil, err
		}
	}
}

func pause(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readCodeLine reads the owner's 1 line and keeps at most [maxCodeLine] bytes of it. A longer line is read to its end and
// returned empty, which [agentdoc.ReadCode] takes as a typo, so its rest is never read as the next answer. The end of input
// before any text is [errNoCode].
func readCodeLine(in *bufio.Reader) ([]byte, error) {
	var line []byte
	read, long := 0, false
	for {
		b, err := in.ReadByte()
		if err != nil {
			if read == 0 {
				return nil, errNoCode
			}
			break
		}
		read++
		if b == '\n' {
			break
		}
		if len(line) == maxCodeLine {
			long = true
			continue
		}
		line = append(line, b)
	}
	if long {
		return nil, nil
	}
	return bytes.TrimSuffix(line, []byte{'\r'}), nil
}

// cancelAfter cancels the invite with the reason MISMATCH. A cancel that fails is joined to cause and sent again by
// [Approval.Close] with the reason OWNER, because the invite must end after `Seal` and after the last miss.
func (r *Approval) cancelAfter(ctx context.Context, cause error) error {
	state, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_MISMATCH)
	switch {
	case err != nil:
		r.cancelOnClose = true
		return errors.Join(cause, fmt.Errorf("the invite could not be cancelled. This device approves it no more and tries the cancel again when this command ends. The invite ends at %s anyway: %w", hhmm(r.expires), err))
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return errors.Join(cause, fmt.Errorf("your policy holds that key already: run tilism agent revoke %s", r.name))
	}
	return fmt.Errorf("%w, so the invite for %[2]s is cancelled. Run tilism agent add %[2]s for a new one, and give the agent the new token", cause, canon.ShellWord(r.name))
}

// cancel is the 1 way that this run cancels its own invite. It records that the invite needs no cancel when the service took it.
func (r *Approval) cancel(ctx context.Context, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
	state, err := r.sess.cancel(ctx, r.id, reason)
	r.ended = r.ended || err == nil
	return state, err
}

// cancel sends the cancel of invite id under a call token of the read key, which needs no touch because a cancel can only end
// an invite. It is the 1 place that sends it.
func (s inviteSession) cancel(ctx context.Context, id string, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
	return coordinator.CancelInvite(ctx, s.service, s.tenant, s.call, id, reason)
}

// openRows is the tenant's open or joined invites for name, from 1 page of the listing. A page with a next is an error,
// because the service holds at most [inviteRowsMax] rows, and nothing is read past it.
func (s inviteSession) openRows(ctx context.Context, name string) ([]*ownerv1.InviteRow, error) {
	resp, err := coordinator.ListInvites(ctx, s.service, s.tenant, s.read, nil)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedToken("the read of the invites", "Nothing was signed", err)
	case err != nil:
		return nil, fmt.Errorf("the invites could not be listed: %w", err)
	case resp.GetNext() != "" || len(resp.GetInvites()) > inviteRowsMax:
		return nil, fmt.Errorf("the coordination service lists more than the %d invites that it keeps, so nothing was asked or signed", inviteRowsMax)
	}
	var open []*ownerv1.InviteRow
	for _, row := range resp.GetInvites() {
		state := row.GetState()
		if row.GetAgent() == name && (state == ownerv1.InviteState_INVITE_STATE_OPEN || state == ownerv1.InviteState_INVITE_STATE_JOINED) {
			open = append(open, row)
		}
	}
	return open, nil
}

// AfterPublish reads the invite after the publish and says when the service does not show it approved. A cancelled invite is
// [ErrApprovedCancelled], whose key is in the policy anyway, any other state is a [LookError], and the invite is not cancelled
// after this.
func (r *Approval) AfterPublish(ctx context.Context) error {
	r.ended = true
	stored, err := coordinator.OwnerGetInvite(ctx, r.sess.service, r.sess.tenant, r.sess.read, r.id)
	switch state := stored.GetState(); {
	case err != nil:
		return &LookError{Text: fmt.Sprintf("The key of %s is in your policy. This device could not read the invite to check that the coordination service shows it approved: %v", r.name, err)}
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return nil
	case state == ownerv1.InviteState_INVITE_STATE_CANCELLED:
		return fmt.Errorf("%w. The key of %s is in your policy from an invite that was cancelled, which the service does when a join token is used twice. Run tilism agent revoke %s unless you know that the agent joined", ErrApprovedCancelled, r.name, r.name)
	default:
		return &LookError{Text: fmt.Sprintf("The key of %s is in your policy, and the coordination service does not show its invite approved yet, only %s. Run tilism status to check", r.name, state)}
	}
}

// Close is [Approval.Close], and it clears the invite secret. It is safe on a nil run.
func (r *InviteRun) Close() error {
	if r == nil {
		return nil
	}
	defer r.pending.Forget()
	return r.Approval.Close()
}

// Close cancels the invite with the reason OWNER only on the ends that [Approval.AwaitJoin] names for it, and on no other end, which another run or device of the owner may
// still finish. An invite whose key the head holds answers APPROVED and is left as it is, so a publish that got through is never undone.
func (r *Approval) Close() error {
	if r == nil || r.ended || !r.cancelOnClose {
		return nil
	}
	// The run's own context may have ended already, by its deadline or its caller, and the cancel is for exactly that run.
	ctx, stop := context.WithTimeout(context.Background(), closeLife)
	defer stop()
	if _, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_OWNER); err != nil {
		return fmt.Errorf("the invite for %s could not be cancelled, and it ends at %s: %w", r.name, hhmm(r.expires), err)
	}
	return nil
}

func hhmm(t time.Time) string { return t.Format("15:04") }
