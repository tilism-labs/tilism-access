package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hostjoin"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	JoinWaitAnswer = "answer"
	JoinWaitReport = "report"

	JoinEndJoined         = "joined"
	JoinEndApplyRefused   = "apply-refused"
	JoinEndDeclined       = "declined"
	JoinEndRootBlocked    = "root-blocked"
	JoinEndNoBreakGlass   = "no-break-glass-account"
	JoinEndOldBuild       = "old-build"
	JoinEndPublishRefused = "publish-refused"

	JoinOfferRefused = "offer-refused"
	JoinNameTaken    = "name-taken"
	JoinAddrTaken    = "addr-taken"

	JoinStopBadCode      = "bad-code"
	JoinStopTooMany      = "too-many"
	JoinStopTooManyJoins = "too-many-joins"
	JoinStopNoRecord     = "no-record"
	JoinStopService      = "service"
	JoinStopOther        = "other"
	JoinStopNoCAKey      = "no-ca-key"
	JoinStopCAKeyInFile  = "ca-key-in-file"

	JoinReasonFormat     = "format"
	JoinReasonHostKey    = "host-key-in-use"
	JoinReasonKRLListing = "krl-listing"
	JoinReasonCAKeyInUse = "ca-key-in-use"
)

// JoinArgs is 1 run of `tilism host join --json`, whose flags the caller has held to their rules. Name is "" for a peek, a
// run with no code and no Cancel goes on from Name's record, and Wait bounds each wait of the run on its own.
type JoinArgs struct {
	Name      string
	Addrs     []string
	Wait      time.Duration
	Peek      bool
	Cancel    bool
	CodeStdin bool
	CodeFile  string
	CAChoice
}

func (a JoinArgs) hasCode() bool { return a.CodeStdin || a.CodeFile != "" }

// JoinResult is where 1 run of `tilism host join` ended, and a field that the run did not reach prints as null. Cause is the
// refusal behind a Stop or an End, and it never holds a byte of the code.
type JoinResult struct {
	Server       string
	Handle       string
	AccountCheck string
	Answered     bool
	Offer        *JoinOffer
	Gets         *JoinGets
	Waiting      string
	End          string
	Stop         string
	Reason       string
	Detail       string
	Cause        error
}

// JoinOffer is the offer that the server sent: Verified once Ta verified, and SuggestedName the offer's hostname when it
// is a server name that the head leaves free.
type JoinOffer struct {
	Offer         hostanchor.Offer
	Verified      bool
	SuggestedName string
}

// JoinGets is what the server gets, or would have got at an end before the approval.
type JoinGets struct {
	RootAccount       string
	BreakGlassAccount string
	Delegation        bool
	HostCert          bool
	RootLogin         string
	RoutineCA         bool
	CAMovesFrom       string
}

// Join is `tilism host join --json`: the peek, the answering run, the run with NAME and no code that goes on from NAME's
// record, and `--cancel`. It returns an error only for a run that prints no document, which is a busy lock or a locked read
// key before anything was sent.
func (p Publisher) Join(ctx context.Context, a JoinArgs) (JoinResult, error) {
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	return p.join(ctx, a, false)
}

// JoinInTerminal is `tilism host join NAME` at a terminal, with each wait bounded by wait. The account check of the head that
// the run follows is said on Admin.Err as soon as the head verifies, so that the owner compares it with the server's before
// the approval.
func (p Publisher) JoinInTerminal(ctx context.Context, name string, addrs []string, ca CAChoice, wait time.Duration) (JoinResult, error) {
	return p.join(ctx, JoinArgs{Name: name, Addrs: addrs, Wait: wait, CodeStdin: len(addrs) > 0, CAChoice: ca}, true)
}

// join is [Publisher.Join] over p as the caller set it, and says the account check on Admin.Err when tell is set.
func (p Publisher) join(ctx context.Context, a JoinArgs, tell bool) (JoinResult, error) {
	j, err := p.openJoin(ctx, a.Wait)
	j.owner.tell = tell
	if err != nil {
		return j.stopped(JoinResult{Server: a.Name}, err)
	}
	switch {
	case a.Cancel:
		return j.cancel(ctx, a.Name)
	case a.Peek:
		return j.peek(ctx, a)
	case a.hasCode():
		return j.answer(ctx, a)
	}
	return j.resume(ctx, a)
}

type joinRun struct {
	p     Publisher
	args  JoinArgs
	run   hostjoin.Run
	owner *joinOwner
	wait  *boundedWait
}

func (p Publisher) openJoin(ctx context.Context, wait time.Duration) (*joinRun, error) {
	j := &joinRun{p: p, owner: &joinOwner{p: p}, wait: &boundedWait{wait: wait}}
	paths, s, err := p.Admin.Owner()
	if err != nil {
		return j, err
	}
	service, err := s.Service()
	if err != nil {
		return j, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		return j, err
	}
	store, err := hostjoin.OpenStore(paths.Owner)
	if err != nil {
		return j, err
	}
	j.wait.Coordinator = hostjoin.Service{S: service, Tenant: s.Tenant, Read: read.Read, Call: read.Call}
	if p.joinCoordinatorOverride != nil {
		j.wait.Coordinator = p.joinCoordinatorOverride
	}
	j.run = hostjoin.Run{Owner: j.owner, Coordinator: j.wait, Store: store, Now: p.Admin.Now}
	return j, nil
}

// boundedWait bounds the wait for the server's confirmation by wait from its first call, and not the run as a whole. reached is
// that the bound ended a wait, which the run reads as the wait `answer` and not as a failure of the service.
type boundedWait struct {
	hostjoin.Coordinator
	wait     time.Duration
	deadline time.Time
	reached  bool
}

func (b *boundedWait) Wait(ctx context.Context, sid []byte, stateWas *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	if b.deadline.IsZero() {
		b.deadline = time.Now().Add(b.wait)
	}
	bounded, cancel := context.WithDeadline(ctx, b.deadline)
	defer cancel()
	resp, err := b.Coordinator.Wait(bounded, sid, stateWas)
	if err != nil && ctx.Err() == nil && bounded.Err() != nil {
		b.reached = true
	}
	return resp, err
}

// joinOwner is the [hostjoin.Owner] of a run: the head is followed and verified under the owner lock, with hosts.json read
// under the same lock. It keeps the last head that it followed and that head's account check for the checks at the
// approval.
type joinOwner struct {
	p     Publisher
	head  *hostjoin.Head
	check string
	tell  bool
}

func (o *joinOwner) Follow(ctx context.Context) (hostjoin.Head, error) {
	var h hostjoin.Head
	err := o.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		read, err := o.p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		head, _, err := o.p.FollowHead(ctx, paths, service, s, read.Read)
		if err != nil {
			return err
		}
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		h = hostjoin.Head{Doc: head.Doc(), Hash: head.Hash(), Service: service, Hosts: store}
		return nil
	})
	if err != nil {
		return hostjoin.Head{}, err
	}
	threshold := int(h.Doc.AdminThreshold) //nolint:gosec // G115: a followed head's threshold is at most 15
	check, err := agentdoc.AccountCheck(h.Doc.Tenant, threshold, policydoc.NamespaceKeys(h.Doc))
	if err != nil {
		return hostjoin.Head{}, err
	}
	if o.tell && check != o.check {
		say(o.p.Admin.Err, "The account check is %s. The server shows the same when this is your account, so approve only if it matches.\n", check)
	}
	o.head, o.check = &h, check
	return h, nil
}

func (o *joinOwner) EnrolVersion(ctx context.Context, head policydoc.Doc, server string) (uint64, error) {
	var version uint64
	err := o.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		read, err := o.p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		version, err = o.p.EnrolVersion(ctx, paths, service, s, read.Read, head, server)
		return err
	})
	return version, err
}

// typedCode is the line that the owner typed, from stdin or from the private file at CodeFile. No error repeats a byte of
// it.
func (j *joinRun) typedCode() ([]byte, error) {
	if j.args.CodeStdin {
		return join.ReadCodeInput(j.p.Admin.In)
	}
	f, err := localstate.OpenPrivateFile(j.args.CodeFile)
	if err != nil {
		return nil, fmt.Errorf("the code that was typed can't be read: %w", err)
	}
	defer func() { _ = f.Close() }()
	return join.ReadCodeInput(f)
}

// readCode is the typed code and its handle, the code's public first group, which is all of the code that a result holds.
// Input that is no code is the stop bad-code, which sends nothing.
func (j *joinRun) readCode(res *JoinResult) ([]byte, error) {
	typed, err := j.typedCode()
	if err != nil {
		return nil, err
	}
	code, err := agentdoc.ReadJoinCode(typed)
	if err != nil {
		return nil, err
	}
	res.Handle = code.Handle
	return typed, nil
}

// peek is the run with --peek: the claim of the code's handle, marked unverified. A peek has no record, so each refusal is a
// stop.
func (j *joinRun) peek(ctx context.Context, a JoinArgs) (JoinResult, error) {
	j.args = a
	var res JoinResult
	typed, err := j.readCode(&res)
	if err != nil {
		return j.stopped(res, err)
	}
	peeked, err := j.run.Peek(ctx, typed)
	if err != nil {
		return j.stopped(res, err)
	}
	res.AccountCheck = peeked.AccountCheck
	res.Offer = &JoinOffer{Offer: peeked.Unverified, SuggestedName: j.suggestedName(peeked.Unverified.Hostname)}
	return res, nil
}

// answer is the run with NAME and a code. A record of NAME past the approval that holds no end is not replaced while the
// head still names NAME, because the server waits for its report, so a new code is the stop name-taken, with nothing sent.
func (j *joinRun) answer(ctx context.Context, a JoinArgs) (JoinResult, error) {
	j.args = a
	res := JoinResult{Server: a.Name}
	typed, err := j.readCode(&res)
	if err != nil {
		return j.stopped(res, err)
	}
	rec, found, err := j.run.Store.Read(a.Name)
	if err != nil {
		return j.stopped(res, err)
	}
	if found && rec.Approved && rec.End == "" {
		head, err := j.owner.Follow(ctx)
		if err != nil {
			return j.stopped(res, err)
		}
		if _, named := head.Doc.Hosts.Get(a.Name); named {
			res.AccountCheck = j.owner.check
			res.Stop, res.Cause = JoinNameTaken, fmt.Errorf("%w: %s is a server of this account", hostjoin.ErrTaken, a.Name)
			return res, nil
		}
	}
	joined, err := j.run.Answer(ctx, typed, a.Name, slices.Clone(a.Addrs))
	if err != nil {
		return j.beforeApproval(ctx, res, err)
	}
	return j.approval(ctx, joined)
}

func (j *joinRun) resume(ctx context.Context, a JoinArgs) (JoinResult, error) {
	j.args = a
	res := JoinResult{Server: a.Name}
	rec, found, err := j.run.Store.Read(a.Name)
	switch {
	case err != nil:
		return j.stopped(res, err)
	case found && rec.Approved:
		return j.afterApproval(ctx, rec)
	}
	joined, err := j.run.Resume(ctx, a.Name)
	if err != nil {
		return j.beforeApproval(ctx, res, err)
	}
	return j.approval(ctx, joined)
}

// cancel is the run with --cancel. A record that holds an end, or that is past the approval, is final; any other record, and
// a name with no record, ends at cancelled.
func (j *joinRun) cancel(ctx context.Context, name string) (JoinResult, error) {
	rec, final, err := j.run.Cancel(ctx, name)
	switch {
	case err != nil:
		return j.stopped(JoinResult{Server: name}, err)
	case final:
		return j.ofRecord(rec), nil
	}
	return JoinResult{Server: name, End: string(hostjoin.EndCancelled)}, nil
}

func (j *joinRun) beforeApproval(ctx context.Context, res JoinResult, err error) (JoinResult, error) {
	switch {
	case errors.Is(err, hostjoin.ErrWaiting), errors.Is(err, hostjoin.ErrEnded), j.wait.reached:
		rec, found, rerr := j.run.Store.Read(res.Server)
		if rerr != nil || !found {
			return j.stopped(res, errors.Join(err, rerr))
		}
		out := j.ofRecord(rec)
		if errors.Is(err, hostjoin.ErrEnded) {
			out.Cause = err
		}
		return out, nil
	}
	return j.stopped(res, err)
}

// approval holds NAME's lock from the read of its record to the write of what the approval did, so that a cancel meanwhile
// waits and then finds the record approved. A refusal ends the join with the service, so that the server drops it.
func (j *joinRun) approval(ctx context.Context, joined hostjoin.Joined) (JoinResult, error) {
	var out approvalOutcome
	err := j.run.Approve(ctx, joined, func(ctx context.Context) (hostjoin.Approval, error) {
		var err error
		out, err = j.publish(ctx, joined)
		return out.did, err
	})
	res := j.joinedResult(joined, out.did)
	switch {
	case errors.Is(err, hostjoin.ErrApproved):
		// The other run's record says what its publish did, which this run did not see.
		rec, found, rerr := j.run.Store.Read(joined.Name)
		if rerr != nil || !found {
			return j.stopped(res, errors.Join(err, rerr))
		}
		return j.afterApproval(ctx, rec)
	case errors.Is(err, hostjoin.ErrEnded):
		return j.beforeApproval(ctx, res, err)
	case err != nil:
		return j.stopped(res, err)
	case !out.did.Published:
		res.End, res.Reason, res.Detail, res.Cause = string(out.did.End), out.did.Reason, out.did.Detail, out.cause
		return res, nil
	}
	return j.reported(ctx, joined, res, out)
}

type approvalOutcome struct {
	did     hostjoin.Approval
	cause   error
	keyDoc  bool
	pub     JoinPublish
	earlier bool
}

// publish follows the head again, because the wait for the server's confirmation may have outlasted the head that the run
// followed before it. A head that already holds this join's publish ([joinRun.landed]) is an earlier run's approval, which
// NAME's check would take for another server's.
func (j *joinRun) publish(ctx context.Context, joined hostjoin.Joined) (approvalOutcome, error) {
	if _, err := j.owner.Follow(ctx); err != nil {
		return approvalOutcome{}, err
	}
	if out, mine, err := j.landed(ctx, joined, nil); mine || err != nil {
		out.earlier = true
		return out, err
	}
	if held := j.taken(joined.Name, joined.Addrs); held.Stop != "" {
		end := hostjoin.Ending{End: hostjoin.End(held.Stop), Detail: held.Detail}
		return approvalOutcome{did: hostjoin.Approval{Ending: end}, cause: held.Cause}, nil
	}
	pub, err := j.p.JoinHost(ctx, HostJoin{Name: joined.Name, Offer: joined.Offer, Addrs: joined.Addrs, Anchor: joined.Anchor, Wait: j.args.Wait,
		CAChoice: j.args.CAChoice})
	if err == nil {
		return approvalOutcome{did: hostjoin.Approval{Published: true, CA: pub.routineCA()}, keyDoc: true, pub: pub}, nil
	}
	switch out, mine, perr := j.landed(ctx, joined, err); {
	case perr != nil:
		return approvalOutcome{}, errors.Join(err, perr)
	case mine:
		out.did.CA = pub.routineCA()
		return out, nil
	}
	if end := j.approvalEnd(joined, err); end.End != "" {
		return approvalOutcome{did: hostjoin.Approval{Ending: end}, cause: err}, nil
	}
	return approvalOutcome{}, err
}

func (j JoinPublish) routineCA() hostjoin.RoutineCA {
	if j.ad == nil || j.ad.ca == nil {
		return hostjoin.RoutineCA{}
	}
	return hostjoin.RoutineCA{Named: true, MovesFrom: caMovesFrom(j.ad.headDoc, j.ad.a.Name)}
}

func (j *joinRun) landed(ctx context.Context, joined hostjoin.Joined, cause error) (_ approvalOutcome, mine bool, _ error) {
	did, keyDoc, mine, err := j.p.joinPublished(ctx, joined)
	if err != nil || !mine {
		return approvalOutcome{}, false, err
	}
	return approvalOutcome{did: did, cause: cause, keyDoc: keyDoc}, true, nil
}

// reported is the run once the record is approved. A publish that landed whole waits for the server's report for at most
// --wait-s, and ends at joined or apply-refused, or at the wait report when no report came. A publish whose key document did
// not go out is the stop service, and the run with NAME and no code sends it.
func (j *joinRun) reported(ctx context.Context, joined hostjoin.Joined, res JoinResult, out approvalOutcome) (JoinResult, error) {
	switch {
	case out.earlier:
		return j.finish(ctx, res)
	case out.cause == nil:
		return j.awaitReport(ctx, joined, res, out.pub)
	case !out.keyDoc:
		// The policy is out and the key document is not, so the run with NAME and no code sends both. The publish's own
		// words name host add's rerun, so the line keeps only the cause.
		res.Stop = JoinStopService
		res.Cause = fmt.Errorf("the policy that names %s is published, and its key document is not, so %[1]s has no access yet. Run tilism host join %[1]s --json again to send it: %w",
			res.Server, rootCause(out.cause))
	default:
		res.Waiting, res.Cause = JoinWaitReport, out.cause
	}
	return res, nil
}

func (j *joinRun) awaitReport(ctx context.Context, joined hostjoin.Joined, res JoinResult, pub JoinPublish) (JoinResult, error) {
	err := pub.AwaitReport(ctx)
	var refused refusedReport
	switch {
	case err == nil:
		res.End = JoinEndJoined
	case errors.As(err, &refused):
		res.End, res.Detail, res.Cause = JoinEndApplyRefused, applyRefusedDetail(res.Server, refused.text), err
	default:
		res.Waiting, res.Cause = JoinWaitReport, err
		return res, nil
	}
	return j.endJoin(ctx, joined, res)
}

func (j *joinRun) afterApproval(ctx context.Context, rec hostjoin.Record) (JoinResult, error) {
	res := j.ofRecord(rec)
	if rec.End != "" {
		return res, nil
	}
	return j.finish(ctx, res)
}

// finish sends what the approval's publish left unsent, the key document and the grants document that waits for it, and is
// then the wait report. Only the run that published waits for the server's report.
func (j *joinRun) finish(ctx context.Context, res JoinResult) (JoinResult, error) {
	if err := j.p.finishJoin(ctx, res.Server); err != nil {
		return j.stopped(res, err)
	}
	res.Waiting = JoinWaitReport
	return res, nil
}

// approvalEnd gives no end for a failure that a run with NAME and no code can get past. ErrJoinAnchor is publish-refused,
// because the server holds the anchor that the answer carried and no rerun sends it another.
func (j *joinRun) approvalEnd(joined hostjoin.Joined, err error) hostjoin.Ending {
	switch {
	case errors.Is(err, ErrNameTaken):
		return hostjoin.Ending{End: JoinNameTaken}
	case errors.Is(err, ErrRootBlocked):
		return hostjoin.Ending{End: JoinEndRootBlocked, Detail: rootBlockedDetail(joined)}
	case errors.Is(err, ErrBreakGlassAccount):
		return hostjoin.Ending{End: JoinEndNoBreakGlass}
	case errors.Is(err, ErrOldBuild):
		return hostjoin.Ending{End: JoinEndOldBuild}
	case errors.Is(err, enrol.ErrNoKRLListing):
		return hostjoin.Ending{End: JoinOfferRefused, Reason: JoinReasonKRLListing}
	case errors.Is(err, hosts.ErrHeldByOther):
		return hostjoin.Ending{End: JoinOfferRefused, Reason: JoinReasonHostKey, Detail: hostKeyDetail(joined.Name, j.holderOfKeys(joined.Offer))}
	case errors.Is(err, ErrCAKeyHeld):
		return hostjoin.Ending{End: JoinOfferRefused, Reason: JoinReasonCAKeyInUse}
	case errors.Is(err, ErrEnrolmentDeclined), errors.Is(err, signer.ErrDeclined):
		return hostjoin.Ending{End: JoinEndDeclined}
	case errors.Is(err, ErrJoinAnchor):
		return hostjoin.Ending{End: JoinEndPublishRefused}
	}
	return hostjoin.Ending{}
}

// endJoin does not write a record that another join of the name took meanwhile. A write that fails records nothing, so
// the run is a stop and the record waits at report.
func (j *joinRun) endJoin(ctx context.Context, joined hostjoin.Joined, res JoinResult) (JoinResult, error) {
	err := j.run.EndJoin(ctx, joined, hostjoin.Ending{End: hostjoin.End(res.End), Reason: res.Reason, Detail: res.Detail})
	switch {
	case errors.Is(err, hostjoin.ErrEnded):
	case err != nil:
		stop := JoinResult{Server: res.Server, Handle: res.Handle, AccountCheck: res.AccountCheck, Offer: res.Offer, Gets: res.Gets}
		return j.stopped(stop, err)
	}
	return res, nil
}

func (j *joinRun) ofRecord(rec hostjoin.Record) JoinResult {
	res := JoinResult{Server: rec.Name, Handle: rec.Handle, AccountCheck: rec.AccountCheck, Answered: rec.Answered, End: string(rec.End),
		Reason: rec.Reason, Detail: rec.Detail}
	if offer, err := hostanchor.DecodeOffer(rec.Offer); err == nil {
		res.Offer = &JoinOffer{Offer: offer, Verified: rec.Confirmed}
		if rec.Confirmed {
			res.Gets = j.gets(offer, hostjoin.Approval{Published: rec.Approved, CA: rec.CA})
		}
	}
	switch {
	case rec.End != "":
	case rec.Approved:
		res.Waiting = JoinWaitReport
	default:
		res.Waiting = JoinWaitAnswer
	}
	return res
}

func (j *joinRun) joinedResult(joined hostjoin.Joined, did hostjoin.Approval) JoinResult {
	return JoinResult{Server: joined.Name, Handle: joined.Handle, AccountCheck: joined.AccountCheck, Answered: true,
		Offer: &JoinOffer{Offer: joined.Offer, Verified: true}, Gets: j.gets(joined.Offer, did)}
}

// gets is what the server of offer gets under the head that this run followed last. Once the approval's publish is published,
// the routine CA is what it did, whatever this run's own flags, so the document says what the approval signs or signed.
func (j *joinRun) gets(offer hostanchor.Offer, did hostjoin.Approval) *JoinGets {
	head := j.followedDoc()
	ca := did.CA
	if !did.Published && j.args.CA {
		ca = hostjoin.RoutineCA{Named: true, MovesFrom: caMovesFrom(head, j.args.Name)}
	}
	g := &JoinGets{Delegation: offer.DelegatePub != nil && enrol.TrustedEKIssuer(offer.EKIssuer), HostCert: hosts.PinCode.Vouches(),
		RoutineCA: ca.Named, CAMovesFrom: ca.MovesFrom}
	breakGlass := head.BreakGlass.Len() > 0
	switch offer.RootLogin {
	case hostanchor.RootDirect:
		if breakGlass {
			g.BreakGlassAccount = "root"
		}
	case hostanchor.RootAccount:
		g.RootAccount = names.TilismRootAccount
		if breakGlass {
			g.BreakGlassAccount = offer.InstallUser
		}
	case hostanchor.RootBlocked:
		return g
	}
	g.RootLogin = rootLoginAccount(g.RootAccount)
	return g
}

func (j *joinRun) followedDoc() policydoc.Doc {
	if j.owner.head == nil {
		return policydoc.Doc{}
	}
	return j.owner.head.Doc
}

func (j *joinRun) suggestedName(hostname string) string {
	if j.owner.head == nil || !names.ValidLowerHost(hostname) {
		return ""
	}
	if _, held := hostjoin.HolderOf(j.owner.head.Doc, hostname); held {
		return ""
	}
	return hostname
}

func (j *joinRun) taken(name string, addrs []string) JoinResult {
	if j.owner.head == nil {
		return JoinResult{}
	}
	if holder, held := hostjoin.HolderOf(j.owner.head.Doc, name); held {
		return JoinResult{Stop: JoinNameTaken, Cause: fmt.Errorf("%w: %s is a name of host %s", hostjoin.ErrTaken, name, holder)}
	}
	for _, a := range addrs {
		if holder, held := hostjoin.HolderOf(j.owner.head.Doc, a); held {
			return JoinResult{Stop: JoinAddrTaken, Detail: addrTakenDetail(a, holder),
				Cause: fmt.Errorf("%w: %s is held by %s", hostjoin.ErrAddrTaken, a, holder)}
		}
	}
	return JoinResult{}
}

func (j *joinRun) holderOfKeys(offer hostanchor.Offer) string {
	if j.owner.head == nil {
		return ""
	}
	for _, k := range []ssh.PublicKey{offer.HostPub, offer.ReportPub} {
		if k == nil {
			continue
		}
		if holder, held, err := j.owner.head.Hosts.Holder(k); err == nil && held {
			return holder
		}
	}
	return ""
}

// stopped is res at the id of err, a refusal that no record holds. In a peek the refusals of a code are stops, and in every
// other run they are ends.
func (j *joinRun) stopped(res JoinResult, err error) (JoinResult, error) {
	if errors.Is(err, localstate.ErrBusy) || errors.Is(err, keys.ErrReadKeyLocked) {
		return JoinResult{}, err
	}
	if res.AccountCheck == "" {
		res.AccountCheck = j.owner.check
	}
	// A run with a code takes the record's mark only from the record of that code, because an older join of NAME is not the
	// one that the app would go on with.
	if res.Server != "" && !j.args.Peek {
		if rec, found, rerr := j.run.Store.Read(res.Server); rerr == nil && found && rec.End == "" && (!j.args.hasCode() || rec.Handle == res.Handle) {
			res.Answered = res.Answered || rec.Answered
		}
	}
	res.Cause = err
	id, reason := joinRefusal(err)
	switch {
	case codeEnds[id] && !j.args.Peek:
		res.End = id
	case id == JoinOfferRefused && !j.args.Peek:
		res.End = id
	default:
		res.Stop = id
	}
	if id == JoinOfferRefused {
		res.Reason = reason
		if reason == JoinReasonHostKey {
			res.Detail = hostKeyDetail(res.Server, "")
		}
	}
	if id == JoinAddrTaken {
		res.Detail = j.taken(res.Server, j.args.Addrs).Detail
	}
	return res, nil
}

// codeEnds are the refusals of a code that end the run's record, and are stops only in a peek, which has none.
var codeEnds = map[string]bool{"tried": true, "no-server": true, "in-use": true, "claimed-twice": true, "used": true}

// joinRefusal is the id of err, and the reason of an offer-refused. A coordination call that failed or timed out is
// service, and a failure that no id names is other.
func joinRefusal(err error) (id, reason string) {
	switch {
	case errors.Is(err, agentdoc.ErrTypo), errors.Is(err, join.ErrNoCode):
		return JoinStopBadCode, ""
	case errors.Is(err, hostjoin.ErrTried):
		return "tried", ""
	case errors.Is(err, hostjoin.ErrNoServer):
		return "no-server", ""
	case errors.Is(err, hostjoin.ErrInUse):
		return "in-use", ""
	case errors.Is(err, hostjoin.ErrClaimedTwice):
		return "claimed-twice", ""
	case errors.Is(err, hostjoin.ErrUsed):
		return "used", ""
	case errors.Is(err, hostjoin.ErrTooManyJoins):
		return JoinStopTooManyJoins, ""
	case errors.Is(err, hostjoin.ErrNoRecord):
		return JoinStopNoRecord, ""
	case errors.Is(err, hostjoin.ErrTaken):
		return JoinNameTaken, ""
	case errors.Is(err, hostjoin.ErrAddrTaken):
		return JoinAddrTaken, ""
	case errors.Is(err, ErrCAKey):
		return JoinStopNoCAKey, ""
	case errors.Is(err, ErrCACustody):
		return JoinStopCAKeyInFile, ""
	case errors.Is(err, hostanchor.ErrOffer):
		return JoinOfferRefused, JoinReasonFormat
	case errors.Is(err, hostjoin.ErrHostKey):
		return JoinOfferRefused, JoinReasonHostKey
	case connect.CodeOf(err) == connect.CodeResourceExhausted:
		return JoinStopTooMany, ""
	case errors.Is(err, context.DeadlineExceeded), connect.CodeOf(err) != connect.CodeUnknown:
		return JoinStopService, ""
	}
	return JoinStopOther, ""
}

func addrTakenDetail(addr, holder string) string {
	return fmt.Sprintf("%s is held by %s.", addr, holder)
}

func hostKeyDetail(name, holder string) string {
	server := cmp.Or(name, "the server")
	if holder == "" {
		return fmt.Sprintf("%s has the same SSH host key as another server of yours, as a cloned image does. Give %s its own host keys, then run the install's join again.", server, server)
	}
	return fmt.Sprintf("%s has the same SSH host key as %s, as a cloned image does. Give %s its own host keys, then run the install's join again.", server, holder, server)
}

func rootBlockedDetail(joined hostjoin.Joined) string {
	return fmt.Sprintf("It says %s. Add %s there, then add %s again.", canon.Quote([]byte(joined.Offer.RootLoginWhy)), names.TilismRootAccount, joined.Name)
}

func applyRefusedDetail(server, why string) string {
	return fmt.Sprintf("It says %s. Fix that on %s, then remove %[2]s and add it again.", canon.Quote([]byte(why)), server)
}

func rootCause(err error) error {
	for {
		inner := errors.Unwrap(err)
		if inner == nil {
			return err
		}
		err = inner
	}
}

// joinPublished is whether the head names joined's server while hosts.json pins it with the report key of joined's offer, and
// whether hosts.json keeps a key document for it. It tells a publish of this join that landed from a refusal and from another
// device's publish of the name.
func (p Publisher) joinPublished(ctx context.Context, joined hostjoin.Joined) (did hostjoin.Approval, keyDoc, mine bool, err error) {
	paths, s, err := p.Admin.Owner()
	if err != nil {
		return did, false, false, err
	}
	head, err := p.StateHead(ctx, paths, s)
	if err != nil {
		return did, false, false, err
	}
	doc := head.Doc()
	if _, named := doc.Hosts.Get(joined.Name); !named {
		return did, false, false, nil
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return did, false, false, err
	}
	record, held := store[joined.Name]
	if !held || joined.Offer.ReportPub == nil || record.ReportKey != keyLine(joined.Offer.ReportPub) {
		return did, false, false, nil
	}
	named := doc.CAHost.Name == joined.Name && doc.RoutineCAOperator == names.OperatorCustomer
	return hostjoin.Approval{Published: true, CA: hostjoin.RoutineCA{Named: named}}, record.KeyDoc != nil, true, nil
}

func (p Publisher) finishJoin(ctx context.Context, server string) error {
	ad := &addition{p: p, a: HostAdd{Name: server}}
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		head, verifier, err := p.FollowHead(ctx, paths, service, s, read.Read)
		if err != nil {
			return err
		}
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		record, held := store[server]
		switch {
		case !held:
			return fmt.Errorf("this device holds no record of %s, which its join published", canon.Quote([]byte(server)))
		case record.KeyDoc != nil:
			return nil
		}
		f := followed{paths: paths, s: s, service: service, read: read, head: head, verifier: verifier, store: store}
		if record.KeyDoc, err = ad.keepKeyDoc(ctx, f, record); err != nil {
			return err
		}
		if err := ad.saveSettled(f, record); err != nil {
			return err
		}
		return p.sendHeld(ctx, service, paths, s, read.Read, read.Call)
	})
}
