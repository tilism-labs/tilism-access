// Package flocktest is the test for the rule of package flock, for locks whose descriptor the holder keeps to itself.
package flocktest

import (
	"testing"

	"golang.org/x/sys/unix"
)

const scanLimit = 1024

// ShareLock keeps a dup of the descriptor that holds the flock on path open until the test ends, standing in for a child
// forked by another goroutine. A holder that gives its lock up by close alone then fails its test, because the next take
// of the lock is refused.
func ShareLock(t testing.TB, path string) {
	t.Helper()
	var want unix.Stat_t
	if err := unix.Stat(path, &want); err != nil {
		t.Fatal(err)
	}
	for fd := 3; fd < scanLimit; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Dev != want.Dev || st.Ino != want.Ino {
			continue
		}
		if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
			continue
		}
		dup, err := unix.Dup(fd)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(dup) })
		return
	}
	t.Fatalf("no descriptor of this process holds the lock on %s", path)
}
