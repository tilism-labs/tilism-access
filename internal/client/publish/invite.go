package publish

import (
	"bufio"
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
	// closeLife is the longest that [InviteRun.Close] spends on the cancel, so that a service that does not answer can't hold
	// the end of a command.
	closeLife = 30 * time.Second
	// maxCodeLine is the most bytes that the owner's answer to the pairing code's question may have. The code is 8 characters,
	// so a longer line is a wrong code and never more input to read.
	maxCodeLine = 64
	// inviteRowsMax is the most invite rows that the service keeps for a tenant, so 1 page of [ownerv1.MaxPage] holds all of
	// them, and a page with a next is a service that is not one.
	inviteRowsMax = 16
)

var (
	// ErrOpenInvite is an invite for the same agent name that is open, which the owner chose to keep. No device can approve
	// it once its run has ended, so the next step is to cancel it or to wait for it.
	ErrOpenInvite = errors.New("an invite for that agent is open, and you chose to keep it. Run tilism agent add again and answer y to cancel it, or run it again once the invite has ended")
	// ErrOtherOpenInvite is a tenant that holds more than 1 open invite for the agent's name, or none that is the 1 this run
	// made, so this device can't tell which invite the owner means. The pairing code was not asked for.
	ErrOtherOpenInvite = errors.New("the coordination service does not list exactly the 1 open invite that this device made for that agent, so it can't tell which agent the code is for. Run tilism agent add again, answer y to cancel the open invites, and give the agent the new token")
	// ErrApprovedCancelled is an invite that was approved and is cancelled now, which the service says when the join token was
	// used twice.
	ErrApprovedCancelled = errors.New("the invite that this key came from was cancelled")

	errNoInvitePolicy = errors.New("this device follows no published policy, and an invite names an agent that your policy will hold. Run tilism publish first")
	errNoCode         = errors.New("no pairing code was typed, so nothing was approved")
)

// InviteRun is the owner's side of 1 agent's invite, from its signature to the publish that approves its join. It holds the
// invite secret in this process and nowhere else, so only this run can approve the join.
type InviteRun struct {
	p       Publisher
	paths   localstate.Paths
	sess    inviteSession
	name    string
	pending *join.Pending
	token   join.Token
	id      string
	head    policydoc.Parsed
	v       sigdoc.Verifier
	in      *bufio.Reader // the owner's answers, read 1 byte at a time so that the question after a question reads its own line
	ended   bool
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
	if !policydoc.ValidAgentName(name) {
		return nil, &UsageError{fmt.Errorf("%s is not an agent name", canon.Quote([]byte(name)))}
	}
	if err := p.needTerminal("an invite asks you for the agent's pairing code", "tilism agent add "+canon.ShellWord(name)); err != nil {
		return nil, err
	}
	r := &InviteRun{p: p, name: name, in: bufio.NewReader(byteReader{p.Admin.In})}
	var signed *commonv1.Signed
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		signed, err = r.begin(ctx, paths, s)
		return err
	})
	if err != nil {
		r.pending.Forget()
		return nil, err
	}
	if lost, err := r.create(ctx, signed); err != nil {
		if lost {
			// The invite may have been stored with its answer lost, so the cancel is best effort. It is [InviteRun.Close]'s,
			// which runs on its own life, because ctx is likely dead by now.
			_ = r.Close()
			err = fmt.Errorf("%w. If the coordination service stored the invite, it ends at %s", err, hhmm(r.pending.Expires()))
		}
		r.pending.Forget()
		return nil, err
	}
	return r, nil
}

// begin is the part of [Publisher.InviteAgent] that holds the owner lock: it follows the head, checks this device's seal key
// in it ([keys.Admin.CheckHelperSealKey]), settles the open invites for the name, makes and seals the invite over that head,
// and has an admin key sign it.
func (r *InviteRun) begin(ctx context.Context, paths localstate.Paths, s *keys.State) (*commonv1.Signed, error) {
	p := r.p
	service, err := s.Service()
	if err != nil {
		return nil, err
	}
	switch later, err := laterState(*s); {
	case err != nil:
		return nil, err
	case !later:
		return nil, errNoInvitePolicy
	}
	r.paths = paths
	if err := r.refuseTakenName(); err != nil {
		return nil, err
	}
	acct, err := keys.AccountOf(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return nil, fmt.Errorf("a join token can't name this account: %w", err)
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return nil, err
	}
	r.head, r.v, err = p.FollowHead(ctx, paths, service, s, read.Read)
	if err != nil {
		return nil, err
	}
	// The gate comes before the open invites are settled, so that a device that can make no invite cancels none either.
	if _, err := p.Admin.CheckHelperSealKey(ctx, *s, r.head.Doc()); err != nil {
		return nil, err
	}
	r.sess = inviteSession{service: service, tenant: s.Tenant, read: read.Read, call: read.Call}
	if err := r.settleOpenInvites(ctx); err != nil {
		return nil, err
	}
	if r.pending, err = join.NewInvite(rand.Reader, p.Admin.Now(), s.Tenant, r.name, r.head); err != nil {
		return nil, err
	}
	if r.token, err = r.pending.Token(acct); err != nil {
		return nil, err
	}
	r.id = r.token.InviteID()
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
func (r *InviteRun) refuseTakenName() error {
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
		return fmt.Errorf("%w: %s. Run tilism agent revoke %s first to give it a new key", policy.ErrAgentExists, r.name, r.name)
	}
	return nil
}

// settleOpenInvites asks the owner about each open or joined invite for the agent's name and cancels it on a yes; a no is
// [ErrOpenInvite]. No device can approve such an invite, because its secret died with the run that made it.
func (r *InviteRun) settleOpenInvites(ctx context.Context) error {
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return err
	}
	for _, row := range rows {
		until := time.Unix(int64(row.GetExpires()), 0) //nolint:gosec // G115: the wire client holds expires to 2^53-1
		yes, err := r.p.Admin.Confirm(r.in, fmt.Sprintf("An invite for %s is open until %s. Cancel it and make a new one?", r.name, hhmm(until)))
		switch {
		case err != nil:
			return err
		case !yes:
			return ErrOpenInvite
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
// [Publisher.AddAgent] prints it once and keeps it nowhere else.
func (r *InviteRun) Token() join.Token { return r.token }

// AwaitJoin waits, with no lock, for the agent's join to reach the invite, verifies it under the admin keys of the head that this run
// followed, and asks the owner for the pairing code. It returns the [join.Matched] that only a code that matched makes. A line that is
// not the code cancels the invite with [ownerv1.CancelReason_CANCEL_REASON_MISMATCH].
func (r *InviteRun) AwaitJoin(ctx context.Context) (join.Matched, error) {
	stored, err := r.waitJoined(ctx)
	if err != nil {
		return join.Matched{}, err
	}
	joined, err := r.pending.Verify(ctx, r.v, policydoc.NamespaceKeys(r.head.Doc()), stored, r.p.Admin.Now())
	if err != nil {
		return join.Matched{}, fmt.Errorf("the join that the coordination service served is not one that this device will approve, so nothing was asked: %w", err)
	}
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return join.Matched{}, err
	}
	if len(rows) != 1 || rows[0].GetInviteId() != r.id {
		return join.Matched{}, ErrOtherOpenInvite
	}
	if !r.p.Admin.Now().Before(r.pending.Expires()) {
		return join.Matched{}, join.ErrExpired
	}
	say(r.p.Admin.Err, "Type the pairing code that tilism shows on the agent's machine: ")
	typed, err := readCodeLine(r.in)
	if err != nil {
		return join.Matched{}, err
	}
	m, err := joined.Match(typed, r.p.Admin.Now())
	if errors.Is(err, join.ErrMismatch) {
		return join.Matched{}, r.cancelAfterMismatch(ctx, err)
	}
	return m, err
}

func (r *InviteRun) waitJoined(ctx context.Context) (*ownerv1.StoredInvite, error) {
	deadline := r.pending.Expires().Add(waitGrace)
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
			return nil, fmt.Errorf("the coordination service shows the invite approved, though this device has not approved it. Your policy may hold a key for %s that you did not add: run tilism agent revoke %s if so", r.name, r.name)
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

// readCodeLine reads at most [maxCodeLine] bytes of the owner's line, and returns a longer line as "", so that it ends in a
// mismatch and never in more input to read. The end of input before any text is [errNoCode].
func readCodeLine(in *bufio.Reader) (string, error) {
	var line []byte
	for {
		b, err := in.ReadByte()
		if err != nil {
			if len(line) == 0 {
				return "", errNoCode
			}
			break
		}
		if b == '\n' {
			break
		}
		if len(line) == maxCodeLine {
			return "", nil
		}
		line = append(line, b)
	}
	return string(line), nil
}

// cancelAfterMismatch answers a wrong code: the secret is gone already, so no device can approve this invite, and the cancel
// makes the service say so. A cancel that fails is joined to the mismatch.
func (r *InviteRun) cancelAfterMismatch(ctx context.Context, mismatch error) error {
	state, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_MISMATCH)
	switch {
	case err != nil:
		return errors.Join(mismatch, fmt.Errorf("the invite could not be cancelled. No device can approve this invite now, and it ends at %s: %w", hhmm(r.pending.Expires()), err))
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return errors.Join(mismatch, fmt.Errorf("your policy holds that key already: run tilism agent revoke %s", r.name))
	}
	return fmt.Errorf("%w, so the invite for %[2]s is cancelled. Run tilism agent add %[2]s for a new one, and give the agent the new token", mismatch, canon.ShellWord(r.name))
}

// cancel is the 1 way that this run cancels its own invite. It records that the invite needs no cancel when the service
// took it.
func (r *InviteRun) cancel(ctx context.Context, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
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
func (r *InviteRun) AfterPublish(ctx context.Context) error {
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

// Close cancels an invite that never reached the publish, with the reason OWNER, and clears the invite secret. An invite whose
// key the head holds answers APPROVED and is left as it is, so a publish that got through is never undone.
func (r *InviteRun) Close() error {
	if r == nil {
		return nil
	}
	defer r.pending.Forget()
	if r.ended {
		return nil
	}
	// The run's own context may have ended already, by its deadline or its caller, and the cancel is for exactly that run.
	ctx, stop := context.WithTimeout(context.Background(), closeLife)
	defer stop()
	if _, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_OWNER); err != nil {
		return fmt.Errorf("the invite for %s could not be cancelled, and it ends at %s: %w", r.name, hhmm(r.pending.Expires()), err)
	}
	return nil
}

func hhmm(t time.Time) string { return t.Format("15:04") }
