//go:build unix

package spool

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// JoinHandleName and JoinAnswerName are the 2 inbox files of a server join, which no drain pass reads. A pass skips only
// these 2 exact names, so any other entry that starts with JoinPrefix is drained.
const (
	JoinPrefix     = "join-"
	JoinHandleName = JoinPrefix + "handle"
	JoinAnswerName = JoinPrefix + "answer"
)

// JoinOfferName and JoinOutcomeName are the outbox files of a join, message 1 and message 3, which apply's join writes and
// sync posts.
const (
	JoinOfferName   = "join-offer.json"
	JoinOutcomeName = "join-outcome.json"
	joinOutboxMode  = 0o640
)

// WriteJoinOffer replaces outbox/join-offer.json with message 1 of a new code, whole or not at all.
func (s *Spool) WriteJoinOffer(o wire.JoinOffer) error {
	b, err := wire.EncodeJoinOffer(o)
	if err != nil {
		return err
	}
	return writeAtomic(s.outbox, JoinOfferName, b, joinOutboxMode, s.l.RootUID, s.l.SyncGID)
}

// WriteJoinOutcome replaces outbox/join-outcome.json with message 3, whole or not at all, for sync to post. It stays beside
// the next code's message 1 until a later outcome replaces it, so a code that root refused is answered while its owner's
// device still waits.
func (s *Spool) WriteJoinOutcome(o wire.JoinOutcome) error {
	b, err := wire.EncodeJoinOutcome(o)
	if err != nil {
		return err
	}
	return writeAtomic(s.outbox, JoinOutcomeName, b, joinOutboxMode, s.l.RootUID, s.l.SyncGID)
}

// RemoveJoinOffer removes message 1 from the outbox, so that sync registers no code that join no longer shows, and makes
// the removal durable. A spool with none is no error.
func (s *Spool) RemoveJoinOffer() error {
	return errors.Join(unlinkFile(s.outbox, JoinOfferName), syncDirFD(s.outbox, "outbox"))
}

// DropJoin removes every spool file of an earlier join from the outbox and the inbox and makes the removals durable, so
// that a join that replaces it starts from a spool that holds nothing of it. A spool with none of them is no error.
func (s *Spool) DropJoin() error {
	return errors.Join(unlinkFile(s.outbox, JoinOutcomeName), s.RemoveJoinOffer(), s.DropJoinInbox())
}

// JoinOfferIs is whether outbox/join-offer.json is message 1 of the code of sid. A nil sid asks whether the outbox holds no
// message 1, and a non-nil one is false when it holds none.
func (s *Spool) JoinOfferIs(sid []byte) (bool, error) {
	b, err := readRegular(s.outbox, JoinOfferName, s.l.RootUID, int64(wire.JoinOfferCap))
	if errors.Is(err, fs.ErrNotExist) {
		return sid == nil, nil
	}
	if err != nil {
		return false, fmt.Errorf("spool: outbox %s: %w", JoinOfferName, err)
	}
	o, err := wire.ParseJoinOffer(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(o.SID, sid), nil
}

// JoinHandle reads inbox/join-handle under the inbox's open rules: a regular file of sync's with 1 link, at most
// [wire.JoinHandleCap] bytes, in the form that [wire.ParseJoinHandle] takes. A missing file is an error that Is
// os.ErrNotExist.
func (s *Spool) JoinHandle() (wire.JoinHandle, error) {
	b, err := readRegular(s.inbox, JoinHandleName, s.l.SyncUID, int64(wire.JoinHandleCap))
	if err != nil {
		return wire.JoinHandle{}, fmt.Errorf("spool: inbox %s: %w", JoinHandleName, err)
	}
	return wire.ParseJoinHandle(b)
}

// TakeJoinAnswer reads inbox/join-answer as [Spool.JoinHandle] reads the handle, to at most [wire.JoinAnswerCap] bytes, and
// removes it before it is parsed, so that 1 file is taken at most once. A missing file is an error that Is os.ErrNotExist,
// and a file that could not be removed is not parsed.
func (s *Spool) TakeJoinAnswer() (wire.JoinAnswer, error) {
	b, err := readRegular(s.inbox, JoinAnswerName, s.l.SyncUID, int64(wire.JoinAnswerCap))
	if errors.As(err, new(Reason)) {
		err = errors.Join(err, s.removeJoinEntry(JoinAnswerName))
	}
	if err != nil {
		return wire.JoinAnswer{}, fmt.Errorf("spool: inbox %s: %w", JoinAnswerName, err)
	}
	if err := unlinkFile(s.inbox, JoinAnswerName); err != nil {
		return wire.JoinAnswer{}, fmt.Errorf("spool: remove inbox %s: %w", JoinAnswerName, err)
	}
	return wire.ParseJoinAnswer(b)
}

// DropJoinInbox removes the handle and the answer of an earlier code from the inbox, unread, and makes the removal
// durable, so that a new code starts from an empty inbox.
func (s *Spool) DropJoinInbox() error {
	return errors.Join(s.removeJoinEntry(JoinHandleName), s.removeJoinEntry(JoinAnswerName), syncDirFD(s.inbox, "inbox"))
}

// removeJoinEntry removes the inbox entry name whatever its type, so that sync cannot keep a directory at a join's name,
// which an unlink of a file refuses with EISDIR.
func (s *Spool) removeJoinEntry(name string) error {
	walk := maxWalk
	if !removeTree(s.inbox, name, s.inboxDev, 0, &walk) {
		return fmt.Errorf("spool: inbox %s could not be removed", name)
	}
	return nil
}

// ConfirmedJoin is the sid of the code whose message 3 in the outbox carries Ta, which is the code of the pending join, and
// false when the outbox holds no message 3 or holds a refusal.
func (s *Spool) ConfirmedJoin() ([]byte, bool, error) {
	b, err := readRegular(s.outbox, JoinOutcomeName, s.l.RootUID, int64(wire.JoinOutcomeCap))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("spool: outbox %s: %w", JoinOutcomeName, err)
	}
	o, err := wire.ParseJoinOutcome(b)
	if err != nil || o.Refused {
		return nil, false, err
	}
	return o.SID, true, nil
}
