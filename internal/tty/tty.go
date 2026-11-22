// Package tty answers whether a file is an interactive terminal, for code that needs a person at the keyboard, such as
// an sk key's touch. It has 1 owner, so no 2 callers can disagree about /dev/null.
package tty

import "os"

// device is the process's controlling terminal, which ssh's `Match exec` command keeps even though its streams are
// redirected.
const device = "/dev/tty"

// Open opens the controlling terminal for reading and writing, or fails when the process has none, as under cron or a
// service. The caller closes it.
func Open() (*os.File, error) {
	return os.OpenFile(device, os.O_RDWR, 0)
}

// Controlling reports whether the process has a controlling terminal that it can open for reading and writing, which is how a
// command with redirected streams, such as ssh's `Match exec`, finds that a person is still there.
func Controlling() bool {
	return terminalAt(device)
}

// terminalAt is [Controlling] over a path that a test can point at a pseudo-terminal, since a test has no controlling
// terminal of its own.
func terminalAt(path string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: path is [device], or a pseudo-terminal that a test made
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return IsTerminal(f)
}

// IsTerminal reports whether f is a terminal: a character device that is not /dev/null, because a command started with
// `</dev/null` has no person to ask. It reports false when f can't be stat'ed.
func IsTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}
