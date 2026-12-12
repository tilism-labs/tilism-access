package localstate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tlmaccess/internal/flock"
)

// ErrBusy is returned when another tlmaccess command holds the lock. Its text is the whole message.
//
//nolint:staticcheck // ST1005: the closing full stop is part of cli.md's sentence
var ErrBusy = errors.New("another tlmaccess command is changing this machine's setup. Wait for it to finish, then try again.")

// lock is a held flock(2) on a lock file. The lock ends when the file is closed, or when the process dies, so a
// crash never leaves one behind.
type lock struct{ f *os.File }

// Release ends the lock, then closes the file ([flock.Release]), and returns the errors of both. The lock file stays.
func (l *lock) Release() error { return flock.Release(l.f) }

// ModeLock is the lock of the mode file. A command that changes local state holds it for the whole setup.
type ModeLock struct{ lock }

type OwnerLock struct{ lock }

type AgentLock struct{ lock }

const EnsureLockFile = "ensure.lock"

// EnsureLock is the lock of the owner's login certificate, which `tlmaccess login` and `tlmaccess ensure` take so that only 1 of them
// signs it at a time. `login` takes it after the owner lock and keeps it while it lets the owner lock go, and `ensure` takes it
// alone.
type EnsureLock struct{ lock }

// LockMode takes the mode file's lock, exclusive and without waiting. A second writer gets ErrBusy.
func LockMode(p Paths) (*ModeLock, error) {
	l, err := take(p.ModeLock)
	if err != nil {
		return nil, err
	}
	return &ModeLock{*l}, nil
}

const OwnerLockFile = "lock"

// IsLockFile reports whether name, a name in an owner state directory, is 1 of its 2 lock files, [OwnerLockFile] and
// [EnsureLockFile]. They hold nothing.
func IsLockFile(name string) bool { return name == OwnerLockFile || name == EnsureLockFile }

// LockOwner takes the owner state's lock. It is a method of the mode lock so that no command can take the 2 locks in
// the wrong order: the mode lock comes first.
func (*ModeLock) LockOwner(p Paths) (*OwnerLock, error) {
	l, err := take(filepath.Join(p.Owner, OwnerLockFile))
	if err != nil {
		return nil, err
	}
	return &OwnerLock{*l}, nil
}

// LockAgent takes the agent directory's lock, which no command takes without the mode lock first. It is apart from the
// owner's lock because a machine that is both an owner and an agent has 2 directories that change on their own.
func (*ModeLock) LockAgent(p Paths) (*AgentLock, error) {
	l, err := take(agentLockPath(p.Agent))
	if err != nil {
		return nil, err
	}
	return &AgentLock{*l}, nil
}

// TryAgent takes the lock of the agent directory agent without waiting and without the mode lock, for `tlmaccess ensure`. A held
// lock is [ErrBusy], and a missing directory is never made and is an error that wraps [fs.ErrNotExist]. Every take of the 3 locks
// is without waiting, so no order of them can deadlock.
func TryAgent(agent string) (*AgentLock, error) {
	l, err := takeIn(agentLockPath(agent))
	if err != nil {
		return nil, err
	}
	return &AgentLock{*l}, nil
}

func agentLockPath(agent string) string { return filepath.Join(agent, "lock") }

// LockEnsure takes the lock of the login certificate, and is a method of the owner lock so that no command can take it
// before the owner lock. It gets [ErrBusy] when `ensure` is signing, and does not wait.
func (*OwnerLock) LockEnsure(p Paths) (*EnsureLock, error) { return TryEnsure(p.Owner) }

// TryEnsure takes the lock of the login certificate in owner without waiting, and without the mode lock or the owner lock, for
// `tlmaccess ensure` and [OwnerLock.LockEnsure]. It never makes the directory, and a missing one is an error that wraps
// [fs.ErrNotExist], so an ensure that waited on `tlmaccess state end-account` does not make it again. A held lock is [ErrBusy].
func TryEnsure(owner string) (*EnsureLock, error) {
	l, err := takeIn(filepath.Join(owner, EnsureLockFile))
	if err != nil {
		return nil, err
	}
	return &EnsureLock{*l}, nil
}

// WaitEnsure is [TryEnsure] that tries again every poll while the lock is held, until ctx ends, and then returns the error of
// ctx. Any error but [ErrBusy] ends the wait at once, and a poll of 0 or less is refused, since it would spin.
func WaitEnsure(ctx context.Context, owner string, poll time.Duration) (*EnsureLock, error) {
	return RetryBusy(ctx, poll, EnsureLockFile, func() (*EnsureLock, error) { return TryEnsure(owner) })
}

// FileLock is the lock of 1 file of a package's own directory in the owner state, which [WaitLock] takes.
type FileLock struct{ lock }

// WaitLock takes the lock file at path. It tries again every poll while the lock is held, until ctx ends, and it then
// returns the error of ctx.
func WaitLock(ctx context.Context, path string, poll time.Duration) (*FileLock, error) {
	return RetryBusy(ctx, poll, filepath.Base(path), func() (*FileLock, error) {
		l, err := take(path)
		if err != nil {
			return nil, err
		}
		return &FileLock{*l}, nil
	})
}

// RetryBusy runs try again every poll while it fails with [ErrBusy], until ctx ends, and then returns the cause of ctx wrapped with what,
// the name of the lock. Any other result of try ends the wait at once, and a poll of 0 or less is refused, since it would spin.
func RetryBusy[L any](ctx context.Context, poll time.Duration, what string, try func() (L, error)) (L, error) {
	var none L
	if poll <= 0 {
		return none, errors.New("localstate: a wait for the lock needs a positive poll")
	}
	for {
		l, err := try()
		if !errors.Is(err, ErrBusy) {
			return l, err
		}
		select {
		case <-ctx.Done():
			return none, fmt.Errorf("localstate: waiting for %s: %w", what, context.Cause(ctx))
		case <-time.After(poll):
		}
	}
}

func take(path string) (*lock, error) {
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, fmt.Errorf("localstate: %w", err)
	}
	return takeIn(path)
}

// takeIn opens and locks the lock file, creating it but not its directory. A directory that is missing is an error that
// wraps [fs.ErrNotExist].
func takeIn(path string) (*lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: a fixed name inside the CLI's own directory
	if err != nil {
		return nil, fmt.Errorf("localstate: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("localstate: lock %s: %w", path, err)
	}
	return &lock{f}, nil
}
