//go:build unix

package syncd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	spoolwire "github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/pkg/svc/dial"
)

const pollSecretSize = 32

// joinRelay is sync's side of a server join, and it reads no value of the PAKE and decides nothing of a join. Every file
// it writes names the code by the sid that sync registered, never by a value that the coordinator sent, and no log line
// of the relay holds the poll secret.
type joinRelay struct {
	side *spool.SyncSide
	log  *slog.Logger
	t    timing
	conn *joinConn
	// codes are the codes that sync has taken from the outbox, oldest first, each kept until its relay is over and the
	// outbox no longer offers its sid, so that sync never takes a sid twice.
	codes  []*joinCode
	kept   []byte
	warned map[string]string
}

type joinConn struct {
	url, pin string
	http     *http.Client
	api      ownerv1connect.OwnerServiceClient
}

type joinCode struct {
	offer  spoolwire.JoinOffer
	secret [pollSecretSize]byte
	api    ownerv1connect.OwnerServiceClient
	// ends is when the relay of the code is over: codeLife after sync took it, since the coordinator expires an
	// unconfirmed record by then, and pendingLife after the confirm.
	ends      time.Time
	handle    string
	stateWas  *ownerv1.HostJoinState
	answered  bool
	confirmed bool
	over      bool
	wait      backoff
}

func newJoinRelay(side *spool.SyncSide, log *slog.Logger, t timing) *joinRelay {
	r := &joinRelay{side: side, log: log, t: t, warned: map[string]string{}}
	// A missing sync/join-codes stands for an empty list, so that a host that never joins never writes the file. A nil
	// kept would cost 1 write.
	r.kept, _ = encodeKept(nil)
	return r
}

func (r *joinRelay) run(ctx context.Context) {
	defer r.dropConn()
	r.resume(time.Now())
	for sleep(ctx, r.t.joinPoll) {
		r.step(ctx, time.Now())
	}
}

// step makes at most 1 call for message 3, 1 for each confirmed code that it watches and 1 for the code that the outbox
// offers, and keeps the codes after each, so that a restart resumes from the last answer. Message 3 goes first, because
// the owner's device waits on it.
func (r *joinRelay) step(ctx context.Context, now time.Time) {
	for _, c := range r.codes {
		if !c.over && !now.Before(c.ends) {
			c.over = true
			r.log.Info("the join code's time is up, so sync relays it no more", "handle", c.handle, "confirmed", c.confirmed)
		}
	}
	r.postOutcome(ctx, now)
	r.keep()
	for _, c := range r.codes {
		if c.confirmed && !c.over && c.wait.ready(now) {
			r.watch(ctx, now, c)
			r.keep()
		}
	}
	c := r.current(now)
	switch {
	case c == nil || c.over || !c.wait.ready(now):
	case c.handle == "":
		r.register(ctx, now, c)
	case !c.answered:
		r.poll(ctx, now, c)
	}
	r.keep()
}

// current is the code of the message 1 that the outbox holds, and nil when the outbox holds none. A new code is taken
// only once sync/join-codes keeps it, so that no poll secret reaches the coordinator that a restart could lose.
func (r *joinRelay) current(now time.Time) *joinCode {
	o, err := r.side.JoinOffer()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.warn(spool.JoinOfferName, err)
		return nil
	}
	delete(r.warned, spool.JoinOfferName)
	offers := func(c *joinCode) bool { return err == nil && bytes.Equal(c.offer.SID, o.SID) }
	for _, c := range r.codes {
		if !c.answered && !offers(c) {
			c.over = true
		}
	}
	r.codes = slices.DeleteFunc(r.codes, func(c *joinCode) bool { return c.over && !offers(c) })
	if err != nil {
		return nil
	}
	if c := r.code(o.SID); c != nil {
		c.offer = o
		return c
	}
	api, err := r.client(o.CoordinatorURL, o.CoordinatorPin)
	if err != nil {
		r.warn(spool.JoinOfferName, err)
		return nil
	}
	c := &joinCode{offer: o, api: api, ends: now.Add(r.t.codeLife)}
	if _, err := rand.Read(c.secret[:]); err != nil {
		r.warn(spool.JoinOfferName, err)
		return nil
	}
	r.codes = append(r.codes, c)
	if !r.keep() {
		r.codes = r.codes[:len(r.codes)-1]
		return nil
	}
	return c
}

func (r *joinRelay) code(sid []byte) *joinCode {
	for _, c := range r.codes {
		if bytes.Equal(c.offer.SID, sid) {
			return c
		}
	}
	return nil
}

// registerRetries are the coordinator's codes after which sync registers a code again. The same sid, Ya, offer and hash
// are a retry that the coordinator answers with the record that it holds, and every retry stays within the code's 900 s
// (ends).
var registerRetries = []connect.Code{connect.CodeUnavailable, connect.CodeResourceExhausted}

func (r *joinRelay) register(ctx context.Context, now time.Time, c *joinCode) {
	hash := sha256.Sum256(c.secret[:])
	cctx, cancel := context.WithTimeout(ctx, r.t.call)
	defer cancel()
	resp, err := c.api.RegisterHostJoin(cctx, &ownerv1.RegisterHostJoinRequest{Sid: c.offer.SID, Ya: c.offer.YA, Offer: c.offer.Offer, PollSecretHash: hash[:]})
	var ce *connect.Error
	switch {
	case errors.As(err, &ce) && ce.IsRemote() && !slices.Contains(registerRetries, ce.Code()):
		c.over = true
		r.log.Warn("the coordinator refused to register the join code, so sync relays it no more", "err", logText(err))
		return
	case err != nil:
		r.failed(ctx, now, c, "register the join code", err)
		return
	}
	// G115: the wire client holds expires to 1 to 2^53-1, and the spool's own check refuses any value that is not positive.
	h := spoolwire.JoinHandle{Expires: int64(resp.GetExpires()), Handle: resp.GetHandle(), SID: c.offer.SID} //nolint:gosec // G115: as above
	if r.deliver(ctx, now, c, r.offers, func() error { return r.side.WriteJoinHandle(h) }) {
		c.handle = h.Handle
		r.log.Info("the coordinator registered the join code", "handle", c.handle)
	}
}

// poll asks the coordinator where the code's record stands and writes the answer into the inbox once the record holds
// one. Every state that is neither waiting nor answered, and a record that the coordinator no longer finds, end the
// code, which sync writes as Ended.
func (r *joinRelay) poll(ctx context.Context, now time.Time, c *joinCode) {
	cctx, cancel := context.WithTimeout(ctx, r.t.call)
	defer cancel()
	resp, err := c.api.GetHostJoinAnswer(cctx, &ownerv1.GetHostJoinAnswerRequest{PollSecret: c.secret[:], StateWas: c.stateWas})
	a := spoolwire.JoinAnswer{Ended: true, SID: c.offer.SID}
	switch state := resp.GetState(); {
	case coordinatorSaid(err, connect.CodeNotFound):
	case err != nil:
		r.failed(ctx, now, c, "poll for the join's answer", err)
		return
	case state == ownerv1.HostJoinState_HOST_JOIN_STATE_WAITING || state == ownerv1.HostJoinState_HOST_JOIN_STATE_CLAIMED:
		c.stateWas = &state
		c.wait.succeeded()
		return
	case state == ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED:
		a = spoolwire.JoinAnswer{Answer: resp.GetAnswer(), TB: resp.GetTb(), YB: resp.GetYb(), SID: c.offer.SID}
	}
	if r.deliver(ctx, now, c, r.offers, func() error { return r.side.WriteJoinAnswer(a) }) {
		c.answered = true
		r.log.Info("the join's answer is in the inbox", "handle", c.handle, "ended", a.Ended, "state", resp.GetState().String())
	}
}

// postOutcome posts the message 3 that the outbox holds, for the code of its own sid, once. The sid and not the outbox's
// message 1 picks the code, because a refusal of an earlier code can stay in the outbox beside the next code's message
// 1.
func (r *joinRelay) postOutcome(ctx context.Context, now time.Time) {
	o, err := r.side.JoinOutcome()
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		r.warn(spool.JoinOutcomeName, err)
		return
	}
	delete(r.warned, spool.JoinOutcomeName)
	c := r.code(o.SID)
	if c == nil || !c.answered || c.confirmed || c.over || !c.wait.ready(now) {
		return
	}
	req := &ownerv1.ConfirmHostJoinRequest{PollSecret: c.secret[:]}
	if o.Refused {
		req.Outcome = &ownerv1.ConfirmHostJoinRequest_Refused{Refused: true}
	} else {
		req.Outcome = &ownerv1.ConfirmHostJoinRequest_Ta{Ta: o.TA}
	}
	cctx, cancel := context.WithTimeout(ctx, r.t.call)
	defer cancel()
	resp, err := c.api.ConfirmHostJoin(cctx, req)
	notFound := coordinatorSaid(err, connect.CodeNotFound)
	switch {
	case err != nil && !notFound:
		r.failed(ctx, now, c, "post message 3", err)
	case o.Refused && notFound:
		c.over = true
		r.log.Warn("the coordinator no longer finds the join's record, so the refusal reached nobody", "handle", c.handle)
	case o.Refused:
		c.over = true
		r.log.Info("message 3 is posted", "handle", c.handle, "refused", o.Refused, "state", resp.GetState().String())
	case notFound || resp.GetState() != ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED:
		if r.endPendingJoin(ctx, now, c) {
			r.log.Warn("the coordinator did not store Ta, so its Ended is in the inbox", "handle", c.handle, "not_found", notFound,
				"state", resp.GetState().String())
		}
	default:
		c.confirmed, c.ends, c.wait = true, now.Add(r.t.pendingLife), backoff{until: now.Add(r.t.joinWatch)}
		r.log.Info("message 3 is posted, so sync watches the record for a cancel", "handle", c.handle)
	}
}

// watch polls the record of a confirmed code for a cancel by the owner's device once every joinWatch, until the code's
// ends, while the outbox's message 3 holds the code's Ta. A cancel writes Ended for the Ta's sid, and a not_found
// writes nothing and ends the watch.
func (r *joinRelay) watch(ctx context.Context, now time.Time, c *joinCode) {
	if held, err := r.holdsTa(c); err == nil && !held {
		c.over = true
		r.log.Info("the outbox no longer holds the join's Ta, so sync stops watching its record", "handle", c.handle)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, r.t.call)
	defer cancel()
	confirmed := ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED
	resp, err := c.api.GetHostJoinAnswer(cctx, &ownerv1.GetHostJoinAnswerRequest{PollSecret: c.secret[:], StateWas: &confirmed})
	switch {
	case coordinatorSaid(err, connect.CodeNotFound):
		c.over = true
		r.log.Info("the join's record has ended, so sync stops watching it for a cancel", "handle", c.handle)
	case err != nil:
		if ctx.Err() == nil {
			r.log.Warn("the watch of the join's record failed, so sync tries again at its next poll", "handle", c.handle, "err", logText(err), "retry_in", r.t.joinWatch)
		}
	case resp.GetState() == ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED:
		if r.endPendingJoin(ctx, now, c) {
			r.log.Info("the owner's device cancelled the join, so its Ended is in the inbox", "handle", c.handle)
		}
	}
	// Set after deliver, whose backoff is for the calls before the confirm.
	c.wait = backoff{until: now.Add(r.t.joinWatch)}
}

// endPendingJoin writes Ended for c's sid into the inbox while the outbox's message 3 still holds c's Ta, so that apply
// drops the pending join. It ends c's relay once that is written.
func (r *joinRelay) endPendingJoin(ctx context.Context, now time.Time, c *joinCode) bool {
	ended := spoolwire.JoinAnswer{Ended: true, SID: c.offer.SID}
	if !r.deliver(ctx, now, c, r.holdsTa, func() error { return r.side.WriteJoinAnswer(ended) }) {
		return false
	}
	c.over = true
	return true
}

// deliver runs write, which puts 1 join file of c into the inbox, only while the outbox still holds c's code by holds.
// What a call answered for a code that apply has since replaced or removed never reaches the inbox, and the code is
// stopped.
func (r *joinRelay) deliver(ctx context.Context, now time.Time, c *joinCode, holds func(*joinCode) (bool, error), write func() error) bool {
	held, err := holds(c)
	switch {
	case err == nil && !held:
		c.over = true
		r.log.Info("the outbox no longer holds the join code, so sync drops what the coordinator answered for it", "handle", c.handle)
		return false
	case err == nil:
		err = write()
	}
	if err != nil {
		r.failed(ctx, now, c, "write the join's inbox file", err)
		return false
	}
	c.wait.succeeded()
	return true
}

func (r *joinRelay) offers(c *joinCode) (bool, error) {
	o, err := r.side.JoinOffer()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && bytes.Equal(o.SID, c.offer.SID), err
}

// holdsTa says whether the outbox's message 3 is the Ta of c's code. It is false when the outbox holds none, a refusal,
// or the message 3 of a later code.
func (r *joinRelay) holdsTa(c *joinCode) (bool, error) {
	o, err := r.side.JoinOutcome()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && !o.Refused && bytes.Equal(o.SID, c.offer.SID), err
}

// failed starts or doubles c's backoff and logs why, unless ctx has ended, which is sync stopping. Every retry stays
// within the code's ends, past which step stops the code.
func (r *joinRelay) failed(ctx context.Context, now time.Time, c *joinCode, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	wait := c.wait.grow(now, r.t.joinBackoff, r.t.joinMaxBackoff)
	r.log.Warn("the join's relay failed, so sync tries again after its backoff", "step", what, "handle", c.handle, "err", logText(err), "retry_in", wait)
}

func (r *joinRelay) warn(name string, err error) {
	text := logText(err)
	if r.warned[name] == text {
		return
	}
	r.warned[name] = text
	r.log.Warn("the join's relay cannot read or write a file", "file", name, "err", text)
}

// client is the OwnerService client of the coordinator at url and pin. Message 1 carries no root certificate, so a
// ca-sha256 pin takes its root from the coordinator's handshake, and a chain that holds no root of the pin is refused
// at every handshake.
func (r *joinRelay) client(url, pin string) (ownerv1connect.OwnerServiceClient, error) {
	if r.conn != nil && r.conn.url == url && r.conn.pin == pin {
		return r.conn.api, nil
	}
	coord, err := svc.FromToken(url, pin)
	if err != nil {
		return nil, err
	}
	hc, err := dial.Client(coord)
	if err != nil {
		return nil, err
	}
	r.dropConn()
	r.conn = &joinConn{url: url, pin: pin, http: hc, api: ownerv1connect.NewOwnerServiceClient(wire.NewClient(hc, coord.URL()))}
	return r.conn.api, nil
}

func (r *joinRelay) dropConn() {
	if r.conn != nil {
		r.conn.http.CloseIdleConnections()
	}
}
