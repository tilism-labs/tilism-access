// Package flock is the one way a lock taken with flock(2) is given up: every holder unlocks first. A flock belongs to
// the open file description, so a child forked while it is held keeps the lock until it execs if it is released by close
// alone.
package flock

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Unlock ends the flock on fd for every descriptor that shares its open file description, and leaves fd open.
func Unlock(fd int) error { return unix.Flock(fd, unix.LOCK_UN) }

// Release unlocks f and then closes it, and returns the errors of both. The close runs when the unlock fails, so that a
// failure never leaks the descriptor.
func Release(f *os.File) error {
	var unlockErr error
	if err := Unlock(int(f.Fd())); err != nil {
		unlockErr = fmt.Errorf("flock: unlock %s: %w", f.Name(), err)
	}
	return errors.Join(unlockErr, f.Close())
}
