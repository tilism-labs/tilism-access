// Package hostjoin is the owner's device's run of a server join, from the code that the owner typed to an offer that Ta
// verified. Nothing here signs anything or records the offer as the server's before Ta verifies, and the code's secret and
// PRS go into no call but the PAKE's, and into no record, error or log.
package hostjoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/cpace"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var (
	ErrNoServer     = errors.New("hostjoin: no server is waiting with that code")
	ErrInUse        = errors.New("hostjoin: another account is entering that code")
	ErrUsed         = errors.New("hostjoin: another account answered that code")
	ErrClaimedTwice = errors.New("hostjoin: this account claimed that code twice")
	ErrTooManyJoins = errors.New("hostjoin: this account has too many joins waiting")
	// ErrHostKey is an offer whose host key or report key this device holds for another server, or whose host key the head
	// revokes.
	ErrHostKey = errors.New("hostjoin: this device can't trust the server's key for it")
	// ErrTaken is a name, and ErrAddrTaken an address, that a host of the head holds.
	ErrTaken     = errors.New("hostjoin: a server of this account has that name")
	ErrAddrTaken = errors.New("hostjoin: a server of this account has that address")
	// ErrWaiting is a run whose context ended while it waited for message 3, which leaves the record for a later run.
	ErrWaiting  = errors.New("hostjoin: the server has not confirmed the code yet")
	ErrNoRecord = errors.New("hostjoin: no join of that server waits on this device")
	// ErrEnded is a join that has ended. Its error names the [End].
	ErrEnded = errors.New("hostjoin: the join has ended")
	// ErrApproved is an approval of a join that another run of its name approved first ([Run.Approve]), which publishes nothing.
	ErrApproved = errors.New("hostjoin: another run approved the join")
	// ErrOfferChanged is a claim again whose offer is not the one that the peek kept and the owner confirmed the sheet from.
	ErrOfferChanged = errors.New("hostjoin: the service offered other bytes than the peek showed")
)

// Coordinator is the owner's device's 4 calls of a server join, which [Service] makes.
type Coordinator interface {
	Claim(ctx context.Context, handle string) (*ownerv1.ClaimHostJoinResponse, error)
	Answer(ctx context.Context, req *ownerv1.AnswerHostJoinRequest) (ownerv1.HostJoinState, error)
	Wait(ctx context.Context, sid []byte, stateWas *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error)
	Cancel(ctx context.Context, sid []byte) (ownerv1.HostJoinState, error)
}

// Service is the [Coordinator] of the coordination service S for Tenant. Wait signs with a read token, and Claim, Answer
// and Cancel, which store, with a call token that covers the body, because a coordinator holds each procedure to its
// token kind.
type Service struct {
	S      *svc.Service
	Tenant string
	Read   coordinator.Signer
	Call   coordinator.Signer
}

func (s Service) Claim(ctx context.Context, handle string) (*ownerv1.ClaimHostJoinResponse, error) {
	return coordinator.ClaimHostJoin(ctx, s.S, s.Tenant, s.Call, handle)
}

func (s Service) Answer(ctx context.Context, req *ownerv1.AnswerHostJoinRequest) (ownerv1.HostJoinState, error) {
	return coordinator.AnswerHostJoin(ctx, s.S, s.Tenant, s.Call, req)
}

func (s Service) Wait(ctx context.Context, sid []byte, stateWas *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	return coordinator.WaitHostJoin(ctx, s.S, s.Tenant, s.Read, sid, stateWas)
}

func (s Service) Cancel(ctx context.Context, sid []byte) (ownerv1.HostJoinState, error) {
	return coordinator.CancelHostJoin(ctx, s.S, s.Tenant, s.Call, sid)
}

// Head is what step 2 gives the run: the policy head that this device followed and verified, with its hash, and hosts.json
// as it read then, whose keys step 4 holds the offer to.
type Head struct {
	Doc     policydoc.Doc
	Hash    string
	Service *svc.Service
	Hosts   hosts.Hosts
}

// Owner is what the run takes from the owner state. Follow is [publish.Publisher.FollowHead] with hosts.json read under the
// same lock, and EnrolVersion is [publish.Publisher.EnrolVersion] of server under head, which the anchor carries.
type Owner interface {
	Follow(ctx context.Context) (Head, error)
	EnrolVersion(ctx context.Context, head policydoc.Doc, server string) (uint64, error)
}

// Run is 1 run of `tilism host join`. Now is the device's clock.
type Run struct {
	Owner       Owner
	Coordinator Coordinator
	Store       *Store
	Now         func() time.Time
}

// Peeked is a claim's message 1 once step 4 has passed, for the sheet to prefill from. The offer is the service's word,
// so only its hostname and addrs may be shown, marked unchecked.
type Peeked struct {
	Handle       string
	AccountCheck string
	Unverified   hostanchor.Offer
}

// Joined is a join whose Ta verified: the offer that the code bound, the confirmed name and addresses in the owner's order,
// the anchor that the answer carried, and the account check of the followed head. SID is the claim's, which tells this
// join's record from a later one of the name.
type Joined struct {
	Name         string
	SID          []byte
	Handle       string
	Offer        hostanchor.Offer
	Addrs        []string
	Anchor       hostanchor.Anchor
	AccountCheck string
}

// Peek claims the code's handle and, once message 1's form passed, keeps it for [Run.Answer] and returns it, sending
// nothing else. A typo is [agentdoc.ErrTypo], and a code whose secret this device answered is [ErrTried].
func (r Run) Peek(ctx context.Context, typed []byte) (Peeked, error) {
	code, err := agentdoc.ReadJoinCode(typed)
	if err != nil {
		return Peeked{}, err
	}
	mark, err := r.Store.markOf(code)
	if err != nil {
		return Peeked{}, err
	}
	if err := r.unanswered(mark); err != nil {
		return Peeked{}, err
	}
	head, check, err := r.follow(ctx)
	if err != nil {
		return Peeked{}, err
	}
	m1, err := r.claimCode(ctx, code.Handle, mark)
	if err != nil {
		return Peeked{}, err
	}
	offer, err := checkOffer(head, "", m1.Offer)
	if err != nil {
		return Peeked{}, err
	}
	if err := r.Store.keepClaim(m1); err != nil {
		return Peeked{}, err
	}
	return Peeked{Handle: code.Handle, AccountCheck: check, Unverified: offer}, nil
}

// Answer runs the join for the code typed and the name and addresses that the owner confirmed, returning once Ta verifies,
// or [ErrWaiting] when ctx ends first. Any other code whose secret this device answered is [ErrTried], before anything is
// sent. A record of name that has not ended is never overwritten unseen, and the run holds name's lock throughout.
func (r Run) Answer(ctx context.Context, typed []byte, name string, addrs []string) (_ Joined, err error) {
	code, err := agentdoc.ReadJoinCode(typed)
	if err != nil {
		return Joined{}, err
	}
	lock, err := r.Store.lockName(ctx, name)
	if err != nil {
		return Joined{}, err
	}
	defer lock.releaseTo(&err)
	mark, err := r.Store.markOf(code)
	if err != nil {
		return Joined{}, err
	}
	old, found, err := r.Store.Read(name)
	switch {
	case err != nil:
		return Joined{}, err
	case found && old.End == "" && !old.lapsed(r.Now()) && !old.Answered && old.Answer != nil && old.Mark == mark:
		return r.resumeLocked(ctx, lock, name)
	}
	if err := r.unanswered(mark); err != nil {
		return Joined{}, err
	}
	head, check, err := r.follow(ctx)
	if err != nil {
		return Joined{}, err
	}
	if found && old.End == "" {
		if _, named := head.Doc.Hosts.Get(name); old.Approved && named {
			return r.resume(ctx, lock, old)
		}
		if !old.Approved {
			if _, err := r.endWithService(ctx, old, Ending{End: EndCancelled}); err != nil {
				return Joined{}, err
			}
		}
	}
	rec := Record{Name: name, Handle: code.Handle, Mark: mark, Addrs: addrs, AccountCheck: check}
	m1, err := r.claimToAnswer(ctx, rec)
	if err != nil {
		return Joined{}, err
	}
	if _, err := checkOffer(head, name, m1.Offer); err != nil {
		return Joined{}, err
	}
	answer, anchor, err := r.answerFor(ctx, head, name, addrs)
	if err != nil {
		return Joined{}, err
	}
	rec.SID, rec.Ya, rec.Offer, rec.Anchor, rec.ClaimedAt = m1.SID, m1.Ya, m1.Offer, anchor, m1.ClaimedAt
	if rec, err = r.respond(ctx, code, rec, answer); err != nil {
		return Joined{}, err
	}
	if err := r.Store.dropClaim(code.Handle); err != nil {
		return Joined{}, err
	}
	return r.resume(ctx, lock, rec)
}

// Resume goes on from name's record with no code, sending its answer again when the service has not acknowledged it, and
// then waiting for message 3. A name with no record is [ErrNoRecord], and a record that has ended is [ErrEnded] with its
// end.
func (r Run) Resume(ctx context.Context, name string) (_ Joined, err error) {
	lock, err := r.Store.lockName(ctx, name)
	if err != nil {
		return Joined{}, err
	}
	defer lock.releaseTo(&err)
	return r.resumeLocked(ctx, lock, name)
}

func (r Run) resumeLocked(ctx context.Context, lock *nameLock, name string) (Joined, error) {
	if _, _, err := r.follow(ctx); err != nil {
		return Joined{}, err
	}
	rec, found, err := r.Store.Read(name)
	switch {
	case err != nil:
		return Joined{}, err
	case !found || rec.Answer == nil && rec.End == "":
		return Joined{}, fmt.Errorf("%w: %s", ErrNoRecord, name)
	}
	return r.resume(ctx, lock, rec)
}

// Cancel ends name's join at cancelled, and with the service when the record holds a claim, and returns false. A record
// that holds an end or is past the approval is final: Cancel sends nothing and returns it and true.
func (r Run) Cancel(ctx context.Context, name string) (_ Record, _ bool, err error) {
	lock, err := r.Store.lockName(ctx, name)
	if err != nil {
		return Record{}, false, err
	}
	defer lock.releaseTo(&err)
	rec, found, err := r.Store.Read(name)
	switch {
	case err != nil || !found:
		return Record{}, false, err
	case rec.End != "" || rec.Approved:
		return rec, true, nil
	}
	_, err = r.endWithService(ctx, rec, Ending{End: EndCancelled})
	return Record{}, false, err
}

// EndJoin records the end e of joined, ending it with the service first unless the record is past the approval, so a server
// that has the publish keeps its pending join. A record of the name that is another join's, or that holds an end, is
// [ErrEnded], and EndJoin writes nothing and sends nothing.
func (r Run) EndJoin(ctx context.Context, joined Joined, e Ending) (err error) {
	lock, err := r.Store.lockName(ctx, joined.Name)
	if err != nil {
		return err
	}
	defer lock.releaseTo(&err)
	rec, err := r.Store.readJoin(joined.Name, joined.SID)
	switch {
	case err != nil:
		return err
	case rec.Approved:
		return r.Store.write(rec.ended(e))
	}
	_, err = r.endWithService(ctx, rec, e)
	return err
}

// Approval is what the approval's publish of a join did, which [Run.Approve] records. Published marks the record approved and
// keeps CA in it; otherwise a set End is a refusal that no later run gets past, and with neither the record stays as it was.
type Approval struct {
	Published bool
	CA        RoutineCA
	Ending
}

// RoutineCA is what a join's published approval did to the routine CA: Named is that it made the server the routine CA,
// and MovesFrom the CA that it replaced, "" for none. A record keeps it, so that a later run reports the publish and not
// its own flags.
type RoutineCA struct {
	Named     bool   `json:"named"`
	MovesFrom string `json:"moves_from"`
}

// Approve holds name's lock from 1 read of joined's record to the write of what publish did, so a cancel or another run that
// comes meanwhile finds the record as the approval left it. Before publish runs it refuses a record that is not joined's or
// that holds an end with [ErrEnded], and one that another run approved with [ErrApproved].
func (r Run) Approve(ctx context.Context, joined Joined, publish func(context.Context) (Approval, error)) (err error) {
	lock, err := r.Store.lockName(ctx, joined.Name)
	if err != nil {
		return err
	}
	defer lock.releaseTo(&err)
	rec, err := r.Store.readJoin(joined.Name, joined.SID)
	switch {
	case err != nil:
		return err
	case rec.Approved:
		return ErrApproved
	case rec.lapsed(r.Now()):
		return r.expire(ctx, rec)
	}
	did, err := publish(ctx)
	switch {
	case did.Published:
		rec.Approved, rec.CA = true, did.CA
		return errors.Join(err, r.Store.write(rec))
	case did.End != "":
		_, eerr := r.endWithService(ctx, rec, did.Ending)
		return errors.Join(err, eerr)
	}
	return err
}

// endWithService ends rec's join with the service when rec holds a claim, and only then records the end e, or the end that
// the service says the join had first. A not_found answer leaves nothing to cancel, and a failed call records nothing, so
// that the next run sends the cancel again.
func (r Run) endWithService(ctx context.Context, rec Record, e Ending) (End, error) {
	if rec.SID != nil {
		state, err := r.Coordinator.Cancel(ctx, rec.SID)
		switch {
		case connect.CodeOf(err) == connect.CodeNotFound:
		case err != nil:
			return "", fmt.Errorf("hostjoin: the cancel of the join of %s: %w", rec.Name, err)
		case state == ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED:
			e = Ending{End: EndWrongCode}
		case state == ownerv1.HostJoinState_HOST_JOIN_STATE_EXPIRED:
			e = Ending{End: EndExpired}
		}
	}
	return e.End, r.Store.write(rec.ended(e))
}

// expire ends rec, which lapsed before the approval, at expired, and with the service first, so that a server that confirmed
// meanwhile drops its pending join and the tenant's claim frees. It is [ErrEnded] with the end that it recorded.
func (r Run) expire(ctx context.Context, rec Record) error {
	e, err := r.endWithService(ctx, rec, Ending{End: EndExpired})
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: %s", ErrEnded, e)
}

func (r Run) unanswered(mark string) error {
	switch answered, err := r.Store.answered(mark); {
	case err != nil:
		return err
	case answered:
		return ErrTried
	}
	return nil
}

func (r Run) follow(ctx context.Context) (Head, string, error) {
	head, err := r.Owner.Follow(ctx)
	if err != nil {
		return Head{}, "", err
	}
	check, err := AccountCheck(head.Doc)
	if err != nil {
		return Head{}, "", err
	}
	return head, check, nil
}

// AccountCheck is the account check of head, a policy that this device verified: its tenant, admin keys and
// admin_threshold. The owner's device shows it at a join and the install command gives it to the server as
// --expect-account, so that the 2 are 1 value.
func AccountCheck(head policydoc.Doc) (string, error) {
	threshold := int(head.AdminThreshold) //nolint:gosec // G115: a verified head's threshold is at most 15
	return agentdoc.AccountCheck(head.Tenant, threshold, policydoc.NamespaceKeys(head))
}

// claim claims handle and returns its message 1 when the service claimed the record for this account. It does not check
// the sid or Ya length, because [ownerv1.ClaimHostJoinResponse.Validate] refuses a sid that is not 16 bytes or a Ya that
// is not 32 before the run reads it.
func (r Run) claim(ctx context.Context, handle string) (*ownerv1.ClaimHostJoinResponse, error) {
	resp, err := r.Coordinator.Claim(ctx, handle)
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, ErrNoServer
	case err != nil:
		return nil, fmt.Errorf("hostjoin: the claim: %w", err)
	}
	//nolint:exhaustive // the wire's check refuses UNSPECIFIED, and the default arm refuses any claim that this build does not know
	switch resp.GetClaim() {
	case ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED:
		return resp, nil
	case ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_IN_USE:
		return nil, ErrInUse
	case ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_USED:
		return nil, ErrUsed
	case ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED_TWICE:
		return nil, ErrClaimedTwice
	case ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_TOO_MANY_JOINS:
		return nil, ErrTooManyJoins
	default:
		return nil, fmt.Errorf("hostjoin: the service answered the claim with %s", resp.GetClaim())
	}
}

func (r Run) claimCode(ctx context.Context, handle, mark string) (keptClaim, error) {
	claimedAt := r.Now()
	resp, err := r.claim(ctx, handle)
	if err != nil {
		return keptClaim{}, err
	}
	return keptClaim{Handle: handle, Mark: mark, SID: resp.GetSid(), Ya: resp.GetYa(), Offer: resp.GetOffer(), ClaimedAt: claimedAt.Unix()}, nil
}

// claimToAnswer uses the claim that a peek of rec's code kept while the service still holds it, and claims again otherwise.
// The owner confirmed the sheet from the kept offer, so a claim again whose offer differs in any byte ends rec at mismatch
// with [ErrOfferChanged], before anything is signed or answered.
func (r Run) claimToAnswer(ctx context.Context, rec Record) (keptClaim, error) {
	kept, found, err := r.Store.readClaim(rec.Handle, rec.Mark)
	switch {
	case err != nil:
		return keptClaim{}, err
	case found && !kept.lapsed(r.Now()):
		return kept, nil
	}
	m1, err := r.claimCode(ctx, rec.Handle, rec.Mark)
	if err != nil {
		return keptClaim{}, err
	}
	if found && !bytes.Equal(m1.Offer, kept.Offer) {
		rec.SID, rec.Ya, rec.Offer, rec.ClaimedAt = m1.SID, m1.Ya, m1.Offer, m1.ClaimedAt
		return keptClaim{}, r.mismatch(ctx, rec, ErrOfferChanged)
	}
	return m1, nil
}

// checkOffer checks the offer's form, that no host but name holds its host key or report key in head's hosts.json, and that
// head does not revoke the host key, because the join pins that key and the publish certifies it.
func checkOffer(head Head, name string, raw []byte) (hostanchor.Offer, error) {
	offer, err := hostanchor.DecodeOffer(raw)
	if err != nil {
		return hostanchor.Offer{}, err
	}
	for _, key := range []ssh.PublicKey{offer.HostPub, offer.ReportPub} {
		if err := head.Hosts.CheckNotHeld(name, key); err != nil {
			return hostanchor.Offer{}, fmt.Errorf("%w: %w", ErrHostKey, err)
		}
	}
	if head.Doc.RevokesHostKey(offer.HostPub) {
		return hostanchor.Offer{}, fmt.Errorf("%w: your policy revokes its host key", ErrHostKey)
	}
	return offer, nil
}

// answerFor refuses a name or addr that the head's hosts already hold, and returns the answer and the anchor that the
// publish makes for name, as `host add` makes it.
func (r Run) answerFor(ctx context.Context, head Head, name string, addrs []string) (answer, anchor []byte, err error) {
	if holder, held := HolderOf(head.Doc, name); held {
		return nil, nil, fmt.Errorf("%w: %s is a name of host %s", ErrTaken, name, holder)
	}
	for _, a := range addrs {
		if !policydoc.ValidAddr(a) {
			return nil, nil, fmt.Errorf("%w: %s is not an address", bundle.ErrName, canon.Quote([]byte(a)))
		}
		if holder, held := HolderOf(head.Doc, a); held {
			return nil, nil, fmt.Errorf("%w: %s is held by %s", ErrAddrTaken, a, holder)
		}
	}
	version, err := r.Owner.EnrolVersion(ctx, head.Doc, name)
	if err != nil {
		return nil, nil, err
	}
	a, err := enrol.NewAnchor(head.Doc, head.Service, name, version, "")
	if err != nil {
		return nil, nil, err
	}
	labels := make([]string, 0, head.Doc.AdminKeys.Len())
	lines := make([]string, 0, head.Doc.AdminKeys.Len())
	for _, k := range head.Doc.AdminKeys.All() {
		labels, lines = append(labels, k.Label), append(lines, k.Key)
	}
	threshold := int(head.Doc.AdminThreshold) //nolint:gosec // G115: a followed head's threshold is at most 15
	policy := policydoc.Anchor{Keys: lines, Threshold: threshold, Version: head.Doc.Version, Hash: head.Hash}
	if answer, err = hostanchor.EncodeAnswer(hostanchor.Answer{Server: a.Server, Tenant: a.Tenant, Anchor: a, Labels: labels, Policy: policy}); err != nil {
		return nil, nil, err
	}
	if anchor, err = hostanchor.Encode(a); err != nil {
		return nil, nil, err
	}
	return answer, anchor, nil
}

// HolderOf is the host of head that holds s as its name, among its names or among its addrs, which is how step 5 and the
// CLI's check at the approval tell that a name or an address is taken.
func HolderOf(head policydoc.Doc, s string) (string, bool) {
	for e := range head.Hosts.All() {
		h := e.Value
		if e.Name == s || canon.ListHas(h.Names, s) || canon.ListHas(h.Addrs, s) {
			return e.Name, true
		}
	}
	return "", false
}

// respond records the secret's answered mark in 1 atomic step and only then makes Yb and Tb over answer. rec keeps them
// with the hash of the expected Ta before anything is sent, so that a retry sends the same bytes and a later process can
// check Ta.
func (r Run) respond(ctx context.Context, code agentdoc.JoinCode, rec Record, answer []byte) (Record, error) {
	now := r.Now()
	if err := r.Store.markAnswered(ctx, rec.Mark, now); err != nil {
		return Record{}, err
	}
	side, yb, tb, err := cpace.Respond(cpace.Bound{PRS: code.PRS(), SID: rec.SID, AD: answer}, rec.Ya, rec.Offer)
	if err != nil {
		return Record{}, err
	}
	expected := sha256.Sum256(side.ExpectedTa())
	rec.Answer, rec.Yb, rec.Tb, rec.TaSHA256, rec.AnsweredAt = answer, yb, tb, expected[:], now.Unix()
	if err := r.Store.write(rec); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// resume sends rec's answer when the service has not acknowledged it, and then waits for message 3, under name's lock. A
// record that has ended is [ErrEnded], and one past the approval is its join, whatever its age. Any other lapsed record,
// a confirmed one included, ends expired with the service, because the approval has 930 seconds from the answer.
func (r Run) resume(ctx context.Context, lock *nameLock, rec Record) (Joined, error) {
	switch {
	case rec.End != "":
		return Joined{}, fmt.Errorf("%w: %s", ErrEnded, rec.End)
	case rec.Approved:
		return joinedOf(rec)
	case rec.lapsed(r.Now()):
		return Joined{}, r.expire(ctx, rec)
	case rec.Confirmed:
		return joinedOf(rec)
	}
	if !rec.Answered {
		var err error
		if rec, err = r.send(ctx, rec); err != nil {
			return Joined{}, err
		}
	}
	return r.wait(ctx, lock, rec)
}

// send sends rec's answer and marks rec answered once the service says that it holds it. When the claim has lapsed, the
// code is claimed again and the same answer goes only when the claim returns the message 1 that it answered, and any other
// message 1 is [ErrTried].
func (r Run) send(ctx context.Context, rec Record) (Record, error) {
	req := &ownerv1.AnswerHostJoinRequest{Sid: rec.SID, Yb: rec.Yb, Answer: rec.Answer, Tb: rec.Tb}
	state, err := r.Coordinator.Answer(ctx, req)
	if connect.CodeOf(err) == connect.CodeNotFound && !r.Now().Before(time.Unix(rec.ClaimedAt, 0).Add(claimLapse)) {
		claimedAt := r.Now()
		m1, cerr := r.claim(ctx, rec.Handle)
		if cerr != nil {
			return Record{}, cerr
		}
		if !bytes.Equal(m1.GetSid(), rec.SID) || !bytes.Equal(m1.GetYa(), rec.Ya) || !bytes.Equal(m1.GetOffer(), rec.Offer) {
			return Record{}, ErrTried
		}
		rec.ClaimedAt = claimedAt.Unix()
		if err := r.Store.write(rec); err != nil {
			return Record{}, err
		}
		state, err = r.Coordinator.Answer(ctx, req)
	}
	if err != nil {
		return Record{}, fmt.Errorf("hostjoin: the answer: %w", err)
	}
	//nolint:exhaustive // the wire's check refuses WAITING, CLAIMED and UNSPECIFIED, and the default arm refuses any other
	switch state {
	case ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED, ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED:
		rec.Answered = true
		return rec, r.Store.write(rec)
	case ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED:
		return Record{}, r.end(rec, EndCancelled)
	case ownerv1.HostJoinState_HOST_JOIN_STATE_EXPIRED:
		return Record{}, r.end(rec, EndExpired)
	default:
		return Record{}, fmt.Errorf("hostjoin: the service answered the answer with %s", state)
	}
}

// wait long-polls for message 3 until it holds an outcome or ctx ends. Only a Ta that verifies confirms the record, one that
// does not is [cpace.ErrConfirm] and ends it at mismatch, and any other answer only ends the record or waits on. After each
// poll the run goes on from the record as it reads then, so a confirmation or approval made during the poll stands.
func (r Run) wait(ctx context.Context, lock *nameLock, rec Record) (Joined, error) {
	was := ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED
	for {
		if rec.lapsed(r.Now()) {
			return Joined{}, r.expire(ctx, rec)
		}
		cur, resp, callErr, err := r.poll(ctx, lock, rec, &was)
		if err != nil {
			return Joined{}, err
		}
		rec = cur
		switch {
		case rec.Confirmed || rec.Approved:
			return joinedOf(rec)
		case connect.CodeOf(callErr) == connect.CodeNotFound:
			return Joined{}, r.end(rec, EndLost)
		case callErr != nil:
			return Joined{}, fmt.Errorf("hostjoin: the wait for the server's confirmation: %w", callErr)
		}
		//nolint:exhaustive // the wire's check refuses WAITING and UNSPECIFIED, and a record that holds an answer never reads CLAIMED, so the default arm refuses it
		switch resp.GetState() {
		case ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED:
			continue
		case ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED:
			return r.confirm(ctx, rec, resp.GetTa())
		case ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED:
			return Joined{}, r.end(rec, EndWrongCode)
		case ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED:
			return Joined{}, r.end(rec, EndCancelled)
		case ownerv1.HostJoinState_HOST_JOIN_STATE_EXPIRED:
			return Joined{}, r.end(rec, EndExpired)
		default:
			return Joined{}, fmt.Errorf("hostjoin: the service answered the wait with %s", resp.GetState())
		}
	}
}

// waitFloor is the least time from the start of 1 long poll to the next, so that a coordinator that answers ANSWERED at
// once cannot keep the device signing read tokens in a loop.
const waitFloor = time.Second

// poll makes 1 long poll for message 3 of rec with name's lock let go, at least [waitFloor] long when the record still
// waits. Once it holds the lock again it returns name's record as it reads then, with the call's answer and its error. Its
// own err is [ErrWaiting] when ctx ended first, and [ErrEnded] when another run ended or replaced rec's join meanwhile.
func (r Run) poll(ctx context.Context, lock *nameLock, rec Record, was *ownerv1.HostJoinState) (cur Record, resp *ownerv1.WaitHostJoinResponse, callErr, err error) {
	if err := lock.release(); err != nil {
		return Record{}, nil, nil, err
	}
	started := time.Now()
	resp, callErr = r.Coordinator.Wait(ctx, rec.SID, was)
	if callErr == nil && resp.GetState() == ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED {
		pause(ctx, time.Until(started.Add(waitFloor)))
	}
	if ctx.Err() != nil {
		return Record{}, nil, nil, ErrWaiting
	}
	if err := lock.take(ctx); err != nil {
		if ctx.Err() != nil {
			return Record{}, nil, nil, ErrWaiting
		}
		return Record{}, nil, nil, err
	}
	if cur, err = r.Store.readJoin(rec.Name, rec.SID); err != nil {
		return Record{}, nil, nil, err
	}
	return cur, resp, callErr, nil
}

func pause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// confirm checks ta against the Ta that the run expects ([checkTa]). Only then is the offer the server's, and the record
// confirmed.
func (r Run) confirm(ctx context.Context, rec Record, ta []byte) (Joined, error) {
	if err := checkTa(rec.TaSHA256, ta); err != nil {
		return Joined{}, r.mismatch(ctx, rec, err)
	}
	// A writer of the owner state could set Confirmed in the file without Ta, and nothing here checks for that: the owner
	// state is the owner's own (0600), and a process that writes it can already do more.
	rec.Confirmed, rec.TaSHA256 = true, nil
	if err := r.Store.write(rec); err != nil {
		return Joined{}, err
	}
	return joinedOf(rec)
}

// checkTa is [cpace.ErrConfirm] unless the SHA-256 of ta is expected, compared in constant time. An expected that is not a
// SHA-256 is [cpace.ErrConfirm] too, so that a record that lost it confirms nothing.
func checkTa(expected, ta []byte) error {
	got := sha256.Sum256(ta)
	if len(expected) != sha256.Size || subtle.ConstantTimeCompare(got[:], expected) != 1 {
		return cpace.ErrConfirm
	}
	return nil
}

// mismatch ends rec at mismatch for cause, and the join with the service. The record ends even when the cancel fails,
// whose error is joined, because nothing of this run may be confirmed after a mismatch.
func (r Run) mismatch(ctx context.Context, rec Record, cause error) error {
	ended := r.end(rec, EndMismatch)
	if _, err := r.Coordinator.Cancel(ctx, rec.SID); err != nil {
		ended = errors.Join(ended, fmt.Errorf("hostjoin: the cancel after the mismatch: %w", err))
	}
	return errors.Join(cause, ended)
}

func (r Run) end(rec Record, e End) error {
	if err := r.Store.write(rec.ended(Ending{End: e})); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s", ErrEnded, e)
}

func joinedOf(rec Record) (Joined, error) {
	offer, err := hostanchor.DecodeOffer(rec.Offer)
	if err != nil {
		return Joined{}, err
	}
	anchor, err := hostanchor.Decode(rec.Anchor)
	if err != nil {
		return Joined{}, err
	}
	return Joined{Name: rec.Name, SID: rec.SID, Handle: rec.Handle, Offer: offer, Addrs: rec.Addrs, Anchor: anchor, AccountCheck: rec.AccountCheck}, nil
}
