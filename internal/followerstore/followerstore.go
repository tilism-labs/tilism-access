// Package followerstore is the file that holds a [policydoc.Follower]'s record. The approver, the agent and the owner's
// tool share this 1 implementation of the compare-and-save that the follower's safety rests on, because a second one could
// be wrong in another way.
package followerstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/flock"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// maxFile bounds a read of the record: the largest legal one is about 6 MiB as base64, plus the key lines of its anchor
// and signers.
const maxFile = 8 << 20

// The record decides the head that a reader trusts, so only its user may write a directory that the store makes.
// MkdirAll leaves the mode of a directory that exists, so the owner and mode of an existing state directory are checked
// where it is chosen.
const dirMode = 0o700

const lockPoll = 10 * time.Millisecond

// ErrDamaged is a record file that is there and cannot be believed: it is over its cap, it does not decode, or it holds
// more than 1 value. A damaged record is a refusal and never an empty store, because an empty store would let a reader
// enrol again from an anchor that the owner has since replaced.
var ErrDamaged = errors.New("followerstore: the record file is damaged")

// Store keeps the record in 1 file, which a reader and the owner's device both write under an exclusive lock on the file's
// name with ".lock" added. It implements [policydoc.Store].
type Store struct{ path string }

var _ policydoc.Store = (*Store)(nil)

// New is the store of the record at path. The file need not exist, and its directory is made when the first record is
// written.
func New(path string) *Store { return &Store{path: path} }

// Load reads the record, and reports ok false only when there is no file.
func (s *Store) Load(context.Context) (saved policydoc.Saved, ok bool, err error) {
	raw, err := localstate.ReadFile(s.path, maxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return policydoc.Saved{}, false, nil
	case errors.Is(err, localstate.ErrTooLarge):
		return policydoc.Saved{}, false, fmt.Errorf("%w: %w", ErrDamaged, err)
	case err != nil:
		return policydoc.Saved{}, false, fmt.Errorf("followerstore: %w", err)
	}
	if err := localstate.DecodeJSON(raw, &saved); err != nil {
		return policydoc.Saved{}, false, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	return saved, true, nil
}

// Save is the compare-and-save of [policydoc.Store]: under the lock it replaces the record only when the record is
// there, its anchor has next's version and hash, and its head is at version held. Any other record is
// [policydoc.ErrChain] and a damaged one [ErrDamaged], and both are left as they were.
func (s *Store) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	return s.locked(ctx, func() error {
		cur, ok, err := s.Load(ctx)
		switch {
		case err != nil:
			return err
		case !ok:
			return fmt.Errorf("followerstore: there is no record to replace: %w", policydoc.ErrChain)
		case cur.Anchor.Version != next.Anchor.Version || cur.Anchor.Hash != next.Anchor.Hash:
			return fmt.Errorf("followerstore: the record's anchor is version %d, not the %d that this reader follows: %w", cur.Anchor.Version, next.Anchor.Version, policydoc.ErrChain)
		case cur.Version != held:
			return fmt.Errorf("followerstore: the record's head is version %d, not the %d that this reader holds: %w", cur.Version, held, policydoc.ErrChain)
		}
		return s.write(next)
	})
}

// WriteAnchor replaces the record with one of anchor a and no head, which makes every reader that holds an older record refuse
// its next [Store.Save]. Under the lock it refuses with [policydoc.ErrChain] an anchor below the version of the record's
// anchor or head, or one at either version that names another document, and refuses a damaged record with [ErrDamaged].
func (s *Store) WriteAnchor(ctx context.Context, a policydoc.Anchor) error {
	return s.locked(ctx, func() error {
		cur, ok, err := s.Load(ctx)
		if err != nil {
			return err
		}
		if ok {
			if err := refuseOlder(cur, a); err != nil {
				return err
			}
		}
		return s.write(policydoc.Saved{Anchor: a})
	})
}

// refuseOlder is the compare of [Store.WriteAnchor]: a may replace cur only when it is not behind cur's anchor or its head and
// agrees with the document of each that it is level with.
func refuseOlder(cur policydoc.Saved, a policydoc.Anchor) error {
	var why string
	switch {
	case a.Version < cur.Anchor.Version:
		why = fmt.Sprintf("below the record's anchor, which is version %d", cur.Anchor.Version)
	case a.Version < cur.Version:
		why = fmt.Sprintf("below the record's head, which is version %d", cur.Version)
	case a.Version == cur.Anchor.Version && a.Hash != cur.Anchor.Hash:
		why = "at the record's anchor's version, with another hash"
	case a.Version == cur.Version && a.Hash != policydoc.Hash(cur.Signed.Doc):
		why = "at the record's head's version, with another hash"
	default:
		return nil
	}
	return fmt.Errorf("followerstore: the anchor is version %d, %s: %w", a.Version, why, policydoc.ErrChain)
}

func (s *Store) write(saved policydoc.Saved) error {
	raw, err := json.Marshal(saved)
	if err != nil {
		return fmt.Errorf("followerstore: %w", err)
	}
	return localstate.WriteFile(s.path, raw)
}

// locked runs fn holding an exclusive flock on the lock file, which is not the record, because a rename replaces the
// record's inode and a lock on the old one would exclude nothing. It polls without blocking until ctx ends, because a
// blocking flock cannot be cancelled.
func (s *Store) locked(ctx context.Context, fn func() error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), dirMode); err != nil {
		return fmt.Errorf("followerstore: %w", err)
	}
	lock, err := os.OpenFile(s.path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("followerstore: %w", err)
	}
	defer func() { err = errors.Join(err, flock.Release(lock)) }()
	for {
		lockErr := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if lockErr == nil {
			return fn()
		}
		if !errors.Is(lockErr, unix.EWOULDBLOCK) {
			return fmt.Errorf("followerstore: lock %s: %w", lock.Name(), lockErr)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("followerstore: lock %s: %w", lock.Name(), ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}
