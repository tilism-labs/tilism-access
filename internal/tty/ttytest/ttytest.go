//go:build linux

// Package ttytest makes a pseudo-terminal for a test of code that reads or writes a terminal: [tty.IsTerminal] is true for its
// slave, and the line discipline turns echo off for a password read. Only _test.go files import it.
package ttytest

import (
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// Open returns the 2 ends of a new pseudo-terminal. What the master writes is read from the slave as typed input, and what
// is written to the slave is read from the master. Both are closed when the test ends.
func Open(t testing.TB) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("ttytest: opening /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("ttytest: unlocking the slave: %v", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("ttytest: naming the slave: %v", err)
	}
	slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("ttytest: opening the slave: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}
