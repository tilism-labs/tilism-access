package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// errRetentionJump is a page whose first_seq is above the seq that the run asked for: the coordinator dropped rows under the
// run. The chain check starts again once.
var errRetentionJump = errors.New("audit: the coordinator dropped rows under the run")

type walked struct {
	equal bool
	start uint64
}

// chainCheck checks the chain for the run's head, r.target. It returns a [refusal] for each failing verdict, and an ordinary
// error for a read that failed.
func (r *run) chainCheck(ctx context.Context) (walked, error) {
	if held := r.state.Held; held != nil && !r.restart {
		switch {
		case r.target.Seq < held.Seq, r.target.Seq == held.Seq && r.target.Hash != held.Hash:
			return walked{}, refuse(ErrNotExtend, r.signed)
		case r.target.Seq == held.Seq:
			return walked{equal: true}, nil
		}
	}
	for jumps := 0; ; jumps++ {
		w, err := r.walk(ctx)
		if !errors.Is(err, errRetentionJump) {
			return w, err
		}
		if jumps > 0 {
			return walked{}, refuse(ErrRetention, r.signed)
		}
		r.issued = nil
	}
}

type opened struct {
	at    auditlog.Head
	rows  [][]byte
	start uint64
}

func (r *run) walk(ctx context.Context) (walked, error) {
	from, err := r.open(ctx)
	if err != nil {
		return walked{}, err
	}
	at, rows := from.at, from.rows
	for {
		var done bool
		if at, done, err = r.consume(at, rows); err != nil {
			return walked{}, err
		}
		if done {
			return walked{start: from.start}, nil
		}
		p, err := r.next(ctx, at.Seq+1, ownerv1.MaxLimit)
		if err != nil {
			return walked{}, err
		}
		rows = p.rows
	}
}

// open reads the first page and decides where the walk starts. A device that holds a head and is not restarting reads on from
// it, and any other reads as a first check does.
func (r *run) open(ctx context.Context) (opened, error) {
	if held := r.state.Held; held != nil && !r.restart {
		return r.openAfter(ctx, *held)
	}
	return r.openFresh(ctx)
}

func (r *run) openAfter(ctx context.Context, held HeldHead) (opened, error) {
	p, err := r.answer(ctx, &ownerv1.ListAuditRowsRequest{FromSeq: held.Seq + 1, Limit: ownerv1.MaxLimit})
	if err != nil {
		return opened{}, err
	}
	first, err := r.parse(p.rows[0])
	if err != nil {
		return opened{}, err
	}
	if first.Seq == held.Seq+1 {
		return opened{at: held.Head(), rows: p.rows}, nil
	}
	if !gapAllowed(held, p.firstSeq, first, r.now) {
		return opened{}, refuse(fmt.Errorf("%w: the first row is at seq %d, the oldest held is %d, and the held head is at %d", ErrGap, first.Seq, p.firstSeq, held.Seq), r.signed)
	}
	return opened{at: before(first, r.Tenant), rows: p.rows, start: first.TS}, nil
}

// gapAllowed holds when the oldest row that the coordinator holds is above the held head and is the first row served, the held
// head is 30 days old, and the first row is no older than the held head and 30 days old, so that retention could honestly have
// dropped the rows between.
func gapAllowed(held HeldHead, firstSeq uint64, first auditlog.Row, now uint64) bool {
	return firstSeq > held.Seq && first.Seq == firstSeq &&
		held.TS+micros(retention) <= now && first.TS >= held.TS && first.TS+micros(retention) <= now
}

// openFresh chains from the row before the first returned row, which anchors the chain and is never judged. When the first
// returned row is the oldest that the coordinator holds, it must be the tenant's first row or 30 days old, because retention
// drops no row sooner.
func (r *run) openFresh(ctx context.Context) (opened, error) {
	since := sinceTS(r.target.TS)
	p, err := r.answer(ctx, &ownerv1.ListAuditRowsRequest{SinceTs: &since, Limit: ownerv1.MaxLimit})
	if err != nil {
		return opened{}, err
	}
	first, err := r.parse(p.rows[0])
	if err != nil {
		return opened{}, err
	}
	switch {
	case first.Seq == 1 && p.firstSeq == 1:
		return opened{at: auditlog.Head{Hash: auditlog.GenesisHash, Tenant: r.Tenant}, rows: p.rows, start: first.TS}, nil
	case first.Seq == p.firstSeq && first.TS+micros(retention) > r.now:
		return opened{}, refuse(fmt.Errorf("%w: the row at seq %d is %d microseconds old", ErrFirstRow, first.Seq, r.now-first.TS), r.signed)
	case first.Seq == p.firstSeq:
		return opened{at: before(first, r.Tenant), rows: p.rows, start: first.TS}, nil
	}
	pred, err := r.next(ctx, first.Seq-1, 1)
	if err != nil {
		return opened{}, err
	}
	row, hash, err := r.parseHashed(pred.rows[0])
	if err != nil {
		return opened{}, err
	}
	if row.Seq != first.Seq-1 || row.Tenant != r.Tenant {
		return opened{}, refuse(fmt.Errorf("%w: the row before seq %d is at seq %d", ErrRows, first.Seq, row.Seq), r.signed)
	}
	return opened{at: row.Head(hash), rows: p.rows, start: first.TS}, nil
}

// before is the head that a row names as its predecessor, in the device's tenant, so that the chain holds the first row to the
// tenant.
func before(row auditlog.Row, tenant string) auditlog.Head {
	return auditlog.Head{Hash: row.PrevHash, Seq: row.Seq - 1, Tenant: tenant}
}

// sinceTS is the since_ts of a first check whose head has the ts head: 2 longest routine lifetimes before it, and at least 1,
// which is the least that a request may name.
func sinceTS(head uint64) uint64 {
	if window := micros(firstWindow); head > window {
		return head - window
	}
	return 1
}

// consume chains rows onto at 1 row at a time so that it stops at the target, and reports done once a row at the target's seq
// hashes to the target's hash. Rows that pass the target, and a row at its seq of another hash, are refusals.
func (r *run) consume(at auditlog.Head, rows [][]byte) (auditlog.Head, bool, error) {
	for _, raw := range rows {
		next, read, err := auditlog.Chain(at, [][]byte{raw})
		if err != nil {
			return at, false, refuse(fmt.Errorf("%w: %w", ErrRows, err), r.signed)
		}
		at = next
		for _, row := range read {
			if row.Kind == auditlog.KindCertIssued {
				row.Detail = ""
				r.issued = append(r.issued, row)
			}
		}
		switch {
		case at.Seq > r.target.Seq:
			return at, false, refuse(fmt.Errorf("%w: a row at seq %d is past the head at %d", ErrTarget, at.Seq, r.target.Seq), r.signed)
		case at.Seq == r.target.Seq && at.Hash != r.target.Hash:
			return at, false, refuse(fmt.Errorf("%w: the row at seq %d does not hash to the head's hash", ErrTarget, at.Seq), r.signed)
		case at.Seq == r.target.Seq:
			return at, true, nil
		}
	}
	return at, false, nil
}

// answer is a page that holds at least 1 row, whose head is held to the run's: a head below the target's seq, or at it with
// another hash, is a refusal that keeps that head. An answer with no rows says that the coordinator did not serve the rows
// up to its head, which ends the run.
func (r *run) answer(ctx context.Context, req *ownerv1.ListAuditRowsRequest) (page, error) {
	p, found, err := r.fetch(ctx, req)
	switch {
	case err != nil:
		return page{}, err
	case !found:
		return page{}, fmt.Errorf("%w: the coordinator answered that it holds no row", ErrNotServed)
	case p.head.Seq < r.target.Seq, p.head.Seq == r.target.Seq && p.head.Hash != r.target.Hash:
		return page{}, refuse(fmt.Errorf("%w: the head at seq %d is not the run's at seq %d", ErrLaterHead, p.head.Seq, r.target.Seq), p.signed)
	case len(p.rows) == 0:
		return page{}, ErrNotServed
	}
	return p, nil
}

// next is the page of up to limit rows from the seq from. A first_seq above from is a retention jump.
func (r *run) next(ctx context.Context, from uint64, limit uint32) (page, error) {
	p, err := r.answer(ctx, &ownerv1.ListAuditRowsRequest{FromSeq: from, Limit: limit})
	if err == nil && p.firstSeq > from {
		return page{}, errRetentionJump
	}
	return p, err
}

// parse is the row of raw, which the run reads before it chains it, to decide where a walk starts. A row that fails the row
// checks is a refusal.
func (r *run) parse(raw []byte) (auditlog.Row, error) {
	row, _, err := r.parseHashed(raw)
	return row, err
}

func (r *run) parseHashed(raw []byte) (auditlog.Row, string, error) {
	row, hash, err := auditlog.ParseRow(raw)
	if err != nil {
		return auditlog.Row{}, "", refuse(fmt.Errorf("%w: %w", ErrRows, err), r.signed)
	}
	return row, hash, nil
}
