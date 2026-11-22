//go:build unix

// Package netdenial asks the kernel whether apply is denied the network: the apply unit sets
// RestrictAddressFamilies=AF_UNIX, so an AF_INET socket is refused there. Probe is the 1 place in apply that makes an
// internet socket, and it never connects.
package netdenial

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// State is the kernel's answer. The zero value is Unknown, so a caller that never asked claims no denial.
type State uint8

const (
	Unknown State = iota
	Denied
	Open
)

// Probe makes an AF_INET stream socket and closes it at once, without connecting. The error is set for Unknown only.
func Probe() (State, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	if s := classify(err); s != Unknown {
		return s, nil
	}
	return Unknown, fmt.Errorf("socket(AF_INET): %w", err)
}

// classify reads the error of the socket call. Only a refusal of the family, or of the right to make a socket, is denial:
// counting an error such as EMFILE as denial would let a full descriptor table claim a network that is not denied.
func classify(err error) State {
	switch {
	case err == nil:
		return Open
	case errors.Is(err, unix.EAFNOSUPPORT), errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return Denied
	default:
		return Unknown
	}
}
