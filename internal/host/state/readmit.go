package state

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// readmitName is the marker of a readmission that has not judged every candidate of its document, so a crash or a failed
// step leaves it. Without it those records would wait for a next document that may never come.
const readmitName = "readmit.json"

// Readmission is state/readmit.json: the document it judges under, the last candidate judged, and when the document was
// recorded. A later run goes on only while Doc is the applied document. Waits keeps that a verdict of the walk waited for a
// quarantine, so a walk cut across runs still knows it.
type Readmission struct {
	Doc   string `bundle:"doc"`
	After string `bundle:"after,omitempty"`
	Since uint64 `bundle:"since,omitempty"`
	Waits bool   `bundle:"waits,omitempty"`
}

var readmitLimits = canon.Limits{MaxBytes: 256, MaxDepth: 1, MaxKey: 8, MaxString: 80, MaxEntries: 4, MaxValues: 5, MaxHeld: 1 << 10}

func (r Readmission) validate() error {
	if !names.ValidPreviousHash(r.Doc) || (r.After != "" && !names.ValidPreviousHash(r.After)) {
		return errors.New("state: readmit.json names no document hash, or no record ID after which to go on")
	}
	return nil
}

func (s *Store) Readmitting(ctx context.Context) (Readmission, bool, error) {
	return read(ctx, s, readmitName, func(b []byte) (Readmission, error) {
		return canon.DecodeChecked(b, readmitLimits, Readmission.validate)
	})
}

// SetReadmitting stores r as the readmission that is unfinished. The caller makes it before it judges a record, so that a
// crash or a failure leaves it.
func (s *Store) SetReadmitting(ctx context.Context, r Readmission) error {
	if err := r.validate(); err != nil {
		return err
	}
	b, err := canon.Encode(&r)
	return s.put(ctx, readmitName, b, err)
}

// Readmitted removes the marker, once every record is judged under its document or that document is no longer applied.
func (s *Store) Readmitted(ctx context.Context) error { return s.remove(ctx, readmitName) }
