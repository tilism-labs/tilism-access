//go:build unix

package syncd

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
)

type asked struct {
	previous *string
	nonce    string
}

func (a asked) applied() string {
	if a.previous == nil {
		return ""
	}
	return *a.previous
}

// route reads the hash and the nonce from the applied report without verifying them. They are used only to ask, and
// apply checks whatever comes back against its own state.
func (s *syncd) route(r wire.Sealed) (asked, bool) {
	a, err := hostreport.DecodeApplied(r.Payload)
	if err != nil {
		s.Log.Error("the applied report does not decode, so sync cannot ask what follows it", "err", logText(err))
		return asked{}, false
	}
	q := asked{nonce: a.Nonce}
	if a.Hash != "" {
		q.previous = &a.Hash
	}
	return q, true
}

// fetch calls Fetch until the coordinator has nothing more for this round, and stages each new answer in b. It also stops at
// an answer with nothing new in it, so that a coordinator that sends the same entries again cannot keep a round going.
func (s *syncd) fetch(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, a asked, hold bool, b *batch) (end, error) {
	req := &hostsyncv1.FetchRequest{Previous: a.previous, Nonce: a.nonce, Hold: hold, After: b.after, AfterRecord: s.afterRecord, Audience: &s.conn.aud}
	records := false
	// ranOut ends the round at an answer that comes only after no record was found above after_record, so the records
	// ran out and the cursor wraps when the round got none.
	ranOut := func(e end, err error) (end, error) {
		s.wrapRecords(records)
		return e, err
	}
	for {
		if b.full() {
			return endCap, nil
		}
		cctx, cancel := context.WithTimeout(ctx, s.t.call)
		resp, err := api.Fetch(cctx, req)
		cancel()
		if coordinatorSaid(err, connect.CodeFailedPrecondition) {
			s.Log.Warn("the coordinator has no path from this host's applied document to the head", "err", logText(err))
			return ranOut(endOffChain, nil)
		}
		if err != nil {
			return "", err
		}
		req.Hold = false
		switch ans := resp.GetAnswer().(type) {
		case nil:
			return ranOut(endNothing, nil)
		case *hostsyncv1.FetchResponse_Grants:
			after := bundle.RecordID(ans.Grants.GetObject())
			if !s.fresh(b, after) {
				return endNothing, nil
			}
			if ok, err := b.add(s.envelope(wire.KindGrants, ans.Grants), after); !ok {
				return endCap, err
			}
			b.after, req.After = &after, &after
		case *hostsyncv1.FetchResponse_Records:
			records = true
			added := 0
			for _, r := range ans.Records.GetEntries() {
				id := bundle.RecordID(r.GetObject())
				if s.fresh(b, id) {
					if ok, err := b.add(s.envelope(wire.KindRevocation, r), id); !ok {
						return endCap, err
					}
					added++
				}
				req.AfterRecord, s.afterRecord = &id, &id
			}
			if added == 0 {
				return endNothing, nil
			}
		case *hostsyncv1.FetchResponse_Proof:
			return ranOut(s.proof(b, a.nonce, ans.Proof))
		default:
			return "", errors.New("syncd: Fetch gave an answer of no known kind")
		}
	}
}

// resume is the `after` that keepAfter left, while the applied hash is still the one that round sent. It does not look
// at the report's bytes, because a host that cannot move its applied hash still reports it again every reportEvery.
func (s *syncd) resume(a asked) *string {
	if s.afterOf != a.applied() {
		return nil
	}
	return s.after
}

// keepAfter is the only place that decides what the next round resumes after. It keeps b.after only when the round
// stopped at the caps and delivered every staged file; otherwise the next round starts at `previous`, because a cursor
// that has left the head's path would hide a replacement document.
func (s *syncd) keepAfter(a asked, b *batch, stoppedAtCaps bool) {
	s.after, s.afterOf = nil, ""
	if stoppedAtCaps {
		s.after, s.afterOf = b.after, a.applied()
	}
}

// fresh says whether the grants document or record with ID id is new to apply: neither staged in this round nor delivered
// since the applied report last changed or resendAfter ago.
func (s *syncd) fresh(b *batch, id string) bool { return !s.sent[id] && !b.ids[id] }

// wrapRecords starts the next round's records from the lowest ID when this one reached their end without getting any. A
// host that is off the chain wraps too, because a new record can sort below its cursor.
func (s *syncd) wrapRecords(got bool) {
	if !got {
		s.afterRecord = nil
	}
}

// proof stages the proof that answers nonce, byte for byte and unread, at most 1 per nonce. A round that staged entries
// ends on nothing instead, so a coordinator cannot send entries that change nothing and have apply run every gap.
func (s *syncd) proof(b *batch, nonce string, p *hostsyncv1.Proof) (end, error) {
	if nonce == s.proved {
		if len(b.staged) > 0 {
			return endNothing, nil
		}
		return endProof, nil
	}
	ok, err := b.add(wire.Envelope{Build: s.Build, Kind: wire.KindSync, Object: p.GetProof(), Sigs: [][]byte{p.GetSig()}}, "")
	if !ok {
		return endCap, err
	}
	b.proof = len(b.staged)
	return endProof, nil
}

func (s *syncd) envelope(k wire.Kind, e *commonv1.Entry) wire.Envelope {
	return wire.Envelope{Build: s.Build, Kind: k, Object: e.GetObject(), Sigs: e.GetSigs()}
}

// batch is what 1 round has staged in sync/, held to apply's per-run caps, so that a run reads every file of a round
// and removes none unread.
type batch struct {
	side   *spool.SyncSide
	staged []spool.Staged
	order  []string
	ids    map[string]bool
	bytes  int
	proof  int
	// after is the hash of the last grants document staged, or the one that the round resumed after while it has
	// staged none. A document that did not fit is never in it.
	after *string
	// policyFiles, markers and requests count the staged files that belong to apply's second and third passes and so
	// stay out of full and bytes.
	policyFiles, markers, requests int
}

func newBatch(side *spool.SyncSide) *batch { return &batch{side: side, ids: map[string]bool{}} }

func (b *batch) full() bool {
	return len(b.staged)-b.policyFiles-b.markers-b.requests >= wire.MaxFiles
}

// add reports false with nothing staged when e would take the round past wire.MaxFiles files or wire.MaxRunBytes bytes.
// A file's size is known only once it is encoded, so one that does not fit is written and then removed.
func (b *batch) add(e wire.Envelope, id string) (bool, error) {
	if b.full() {
		return false, nil
	}
	st, err := b.side.Stage(e)
	if err != nil {
		return false, err
	}
	if b.bytes+st.Size > wire.MaxRunBytes {
		b.side.Discard([]spool.Staged{st})
		return false, nil
	}
	b.bytes += st.Size
	b.keep(st, id)
	return true, nil
}

// addOutside reports false with nothing staged when the round already holds wire.PolicyFiles policy files,
// wire.MaxMarkers marker or wire.RequestFiles requests. Any other kind is an error, because a grants document, a
// revocation or a sync file counts against the caps that add holds.
func (b *batch) addOutside(e wire.Envelope, id string) (bool, error) {
	count, limit, err := b.outsideCap(e.Kind)
	if err != nil {
		return false, err
	}
	if *count >= limit {
		return false, nil
	}
	st, err := b.side.Stage(e)
	if err != nil {
		return false, err
	}
	*count++
	b.keep(st, id)
	return true, nil
}

func (b *batch) outsideCap(k wire.Kind) (*int, int, error) {
	switch k {
	case wire.KindPolicy:
		return &b.policyFiles, wire.PolicyFiles, nil
	case wire.KindMarker:
		return &b.markers, wire.MaxMarkers, nil
	case wire.KindRequest:
		return &b.requests, wire.RequestFiles, nil
	case wire.KindGrants, wire.KindRevocation, wire.KindSync:
	}
	return nil, 0, fmt.Errorf("a %s file belongs to no pass outside the caps", k)
}

func (b *batch) keep(st spool.Staged, id string) {
	b.staged = append(b.staged, st)
	b.order = append(b.order, id)
	if id != "" {
		b.ids[id] = true
	}
}
