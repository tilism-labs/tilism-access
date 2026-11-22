package state

import (
	"context"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/report"
)

func (s *Store) mark(ctx context.Context) (report.Mark, error) {
	m, _, err := read(ctx, s, markName, report.DecodeMark)
	return m, err
}

func (s *Store) setMark(ctx context.Context, change func(*report.Mark)) error {
	m, err := s.mark(ctx)
	if err != nil {
		return err
	}
	before := m
	change(&m)
	if m == before {
		return nil
	}
	b, err := report.EncodeMark(m)
	return s.put(ctx, markName, b, err)
}

func (s *Store) TimeMark(ctx context.Context) (uint64, error) {
	m, err := s.mark(ctx)
	return m.Time, err
}

func (s *Store) SetTimeMark(ctx context.Context, mark uint64) error {
	return s.setMark(ctx, func(m *report.Mark) { m.Time = mark })
}

func (s *Store) SyncProofTS(ctx context.Context) (uint64, bool, error) {
	m, err := s.mark(ctx)
	return m.ProofTS, m.ProofTS != 0, err
}

// RecordSync is that apply verified a sync at now: a proof with the ts proofTS, or proofTS 0 for the owner's one-shot,
// which carries none and leaves the proof's ts as it was.
func (s *Store) RecordSync(ctx context.Context, now time.Time, proofTS uint64) error {
	return s.setMark(ctx, func(m *report.Mark) {
		m.LastVerifiedSync = uint64(max(now.Unix(), 0))
		if proofTS != 0 {
			m.ProofTS = proofTS
		}
	})
}

// KeepRejected stores the newest grants document that the host reverted or refused, replacing the one before, and writes
// nothing when the file already holds it. The empty hash at version 0 clears it.
func (s *Store) KeepRejected(ctx context.Context, hash string, version uint64) error {
	return s.setMark(ctx, func(m *report.Mark) { m.RejectedHash, m.RejectedVersion = hash, version })
}

// KeptRejected is the document that [Store.KeepRejected] stored, with its version, and false for a host that has none.
func (s *Store) KeptRejected(ctx context.Context) (hash string, version uint64, ok bool, err error) {
	m, err := s.mark(ctx)
	return m.RejectedHash, m.RejectedVersion, m.RejectedHash != "", err
}

func (s *Store) LastVerifiedSync(ctx context.Context) (time.Time, bool, error) {
	m, err := s.mark(ctx)
	return time.Unix(int64(m.LastVerifiedSync), 0), m.LastVerifiedSync != 0, err //nolint:gosec // G115: the decoder holds a value to 2^53-1
}
