package approver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The files of the state directory. head.json is the record of [followerstore], which the owner's device writes the anchor
// into before the approver first starts.
const (
	lockName    = "lock"
	journalName = "journal"
	headName    = "head.json"
)

// ErrLocked is a lock that another holder has, which [daemon.TakeLock] does not wait for. A second approver on a state
// directory refuses it at start, and a spend on the token file's lock waits and tries again.
var ErrLocked = daemon.ErrLocked

// State is what the approver keeps in its state directory. Its lock gives 1 process the directory for as long as the
// State is open.
type State struct {
	Journal  *approvaljournal.Journal
	verify   sigdoc.Verifier
	follower *policydoc.Follower
	follow   func(context.Context) (*policydoc.Follower, error)
	lock     *os.File
}

// Open takes the directory's lock without waiting ([ErrLocked]), follows the anchor in dir/head.json, and opens the
// journal at now, which compacts it. v must be the dual verifier ([sshsig.OpenSSHVerifier]), because a signature is
// trusted only when both Go and ssh-keygen accept it. It refuses a directory with no anchor ([policydoc.ErrInvalid]) or
// a damaged record or journal, and holds the lock only when it succeeds.
func Open(ctx context.Context, dir string, v sigdoc.Verifier, fetch policydoc.Fetch, now time.Time) (*State, error) {
	lock, err := daemon.TakeLock(filepath.Join(dir, lockName))
	if err != nil {
		return nil, err
	}
	store := followerstore.New(filepath.Join(dir, headName))
	s := &State{lock: lock, verify: v, follow: func(ctx context.Context) (*policydoc.Follower, error) {
		return policydoc.NewFollower(ctx, v, fetch, store)
	}}
	if s.follower, err = s.follow(ctx); err == nil {
		s.Journal, err = approvaljournal.Open(filepath.Join(dir, journalName), now)
	}
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return s, nil
}

func (s *State) Close() error { return errors.Join(s.Journal.Close(), s.lock.Close()) }

// Pass is what 1 pass of the approver works from, which does not change from its start to its end: the policy head and the
// delegation of the approver's key in it.
type Pass struct {
	Head       policydoc.Parsed
	Delegation string
}

// Begin compacts the journal at now, brings the follower to the newest head that the coordinator serves, and finds the delegation of
// key in it. Its errors end the pass: [approvaljournal.ErrJournal], the follower's refusals, [approval.ErrUntrustedKey], and
// [policydoc.ErrExpired] or [policydoc.ErrScope] for a delegation that expired or lost the cert kind.
func (s *State) Begin(ctx context.Context, key ssh.PublicKey, now time.Time) (Pass, error) {
	if err := s.Journal.Compact(now); err != nil {
		return Pass{}, err
	}
	if err := s.advance(ctx, now); err != nil {
		return Pass{}, err
	}
	head, _, err := s.follower.Head(now)
	if err != nil {
		return Pass{}, err
	}
	id, ok := head.Doc().DelegationOf(key)
	if !ok {
		return Pass{}, approval.ErrUntrustedKey
	}
	// The pass has no request yet, so it runs only the checks that need none: the delegation's expiry and its kind.
	if err := policydoc.CheckDelegation(head.Doc(), id, now); err != nil {
		return Pass{}, fmt.Errorf("approver: %w", err)
	}
	return Pass{Head: head, Delegation: id}, nil
}

// advance walks the follower to the newest head. A refused save ([policydoc.ErrChain]) leaves a follower at its old head
// for good, as when the owner's device has written a new anchor, so advance makes a new one from the store and walks once
// more; a chain still refused ends the pass.
func (s *State) advance(ctx context.Context, now time.Time) error {
	err := s.walk(ctx, now)
	if !errors.Is(err, policydoc.ErrChain) {
		return err
	}
	f, err := s.follow(ctx)
	if err != nil {
		return err
	}
	s.follower = f
	return s.walk(ctx, now)
}

func (s *State) walk(ctx context.Context, now time.Time) error {
	for more := true; more; {
		var err error
		if more, err = s.follower.Advance(ctx, now); err != nil {
			return err
		}
	}
	return nil
}
