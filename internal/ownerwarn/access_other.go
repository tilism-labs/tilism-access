//go:build !linux

package ownerwarn

import "golang.org/x/sys/unix"

// access asks the kernel whether the effective ids may open p for mode. Only Linux needs faccessat2: elsewhere
// faccessat takes AT_EACCESS itself.
func access(p string, mode uint32) error {
	return unix.Faccessat(unix.AT_FDCWD, p, mode, unix.AT_EACCESS)
}
