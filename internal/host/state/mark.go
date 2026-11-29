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

func (s *Store) LastVerifiedSync(ctx context.Context) (uint64, bool, error) {
	m, err := s.mark(ctx)
	return m.LastVerifiedSync, m.LastVerifiedSync != 0, err
}

// RecordSync records that apply verified a sync proof with ts proofTS, the proof's ts and never the run's mark. The stored
// ts never falls, so an earlier ts, even under a stolen sync key, cannot move the window's start back. A proof ts below
// [Store.FirstSyncApply] lowers it, so a clock far ahead at the first apply does not keep the host unsynced.
func (s *Store) RecordSync(ctx context.Context, proofTS uint64) error {
	return s.setMark(ctx, func(m *report.Mark) {
		m.LastVerifiedSync = max(m.LastVerifiedSync, proofTS)
		if proofTS < m.FirstSyncApply {
			m.FirstSyncApply = proofTS
		}
	})
}

// FirstSyncApply is the host's clock, in Unix seconds, when it first applied a document that sets routine_sync_hours,
// and 0 for a host that has not.
func (s *Store) FirstSyncApply(ctx context.Context) (uint64, error) {
	m, err := s.mark(ctx)
	return m.FirstSyncApply, err
}

// SetFirstSyncApply stores now as [Store.FirstSyncApply] only while the field is 0, so no later document resets the sync
// window. Once set, [Store.RecordSync] moves it only down and [Store.DropSyncMarks] clears it on a tenant change.
func (s *Store) SetFirstSyncApply(ctx context.Context, now time.Time) error {
	return s.setMark(ctx, func(m *report.Mark) {
		if m.FirstSyncApply == 0 {
			m.FirstSyncApply = uint64(max(now.Unix(), 0))
		}
	})
}

// DropSyncMarks sets both sync marks to 0 and keeps the rest of mark.json, the time mark included, which never falls.
func (s *Store) DropSyncMarks(ctx context.Context) error {
	return s.setMark(ctx, func(m *report.Mark) { m.LastVerifiedSync, m.FirstSyncApply = 0, 0 })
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
