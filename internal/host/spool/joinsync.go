//go:build unix

package spool

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

const joinInboxMode = 0o600

// JoinOffer reads outbox/join-offer.json, message 1, under the outbox's open rules: a regular file of root with 1 link,
// at most [wire.JoinOfferCap] bytes, in the form that [wire.ParseJoinOffer] takes. A missing file is an error that Is
// os.ErrNotExist.
func (s *SyncSide) JoinOffer() (wire.JoinOffer, error) {
	b, err := s.readJoinOutbox(JoinOfferName, wire.JoinOfferCap)
	if err != nil {
		return wire.JoinOffer{}, err
	}
	return wire.ParseJoinOffer(b)
}

// JoinOutcome reads outbox/join-outcome.json, message 3, as [SyncSide.JoinOffer] reads message 1, to at most
// [wire.JoinOutcomeCap] bytes.
func (s *SyncSide) JoinOutcome() (wire.JoinOutcome, error) {
	b, err := s.readJoinOutbox(JoinOutcomeName, wire.JoinOutcomeCap)
	if err != nil {
		return wire.JoinOutcome{}, err
	}
	return wire.ParseJoinOutcome(b)
}

func (s *SyncSide) readJoinOutbox(name string, max int) ([]byte, error) {
	s.outboxMu.RLock()
	defer s.outboxMu.RUnlock()
	b, err := readRegular(s.outbox, name, s.l.RootUID, int64(max))
	if err != nil {
		return nil, fmt.Errorf("spool: outbox %s: %w", name, err)
	}
	return b, nil
}

// WriteJoinHandle replaces inbox/join-handle with h, whole or not at all. h passes [wire.EncodeJoinHandle]'s checks
// before anything is written.
func (s *SyncSide) WriteJoinHandle(h wire.JoinHandle) error {
	b, err := wire.EncodeJoinHandle(h)
	if err != nil {
		return err
	}
	return s.deliverJoin(JoinHandleName, b)
}

// WriteJoinAnswer replaces inbox/join-answer with a, whole or not at all. a passes [wire.EncodeJoinAnswer]'s checks
// before anything is written.
func (s *SyncSide) WriteJoinAnswer(a wire.JoinAnswer) error {
	b, err := wire.EncodeJoinAnswer(a)
	if err != nil {
		return err
	}
	return s.deliverJoin(JoinAnswerName, b)
}

// deliverJoin writes raw whole and synced to a temporary file in sync/ and renames it into the inbox as name, so that join
// reads a whole file or none. Sync cannot sync the inbox, so a crash may lose the file, and join then waits as for a call
// that had not come back.
func (s *SyncSide) deliverJoin(name string, raw []byte) error {
	tmp, err := writeTemp(s.sync, name, raw, joinInboxMode, s.l.SyncUID, -1)
	if err != nil {
		return err
	}
	if err := moveInto(s.sync, tmp, s.root, "inbox/"+name); err != nil {
		_ = unlinkFile(s.sync, tmp)
		return fmt.Errorf("spool: deliver inbox %s: %w", name, err)
	}
	return nil
}
