//go:build unix && !linux

package cmd

import "golang.org/x/sys/unix"

// discardInput drops what the terminal at fd holds of input that nobody has read. The BSDs' tcflush passes TIOCFLUSH the
// flag FREAD, which is 1, as TCIFLUSH is.
func discardInput(fd int) error { return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH) }
