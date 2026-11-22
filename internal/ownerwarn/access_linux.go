package ownerwarn

import "golang.org/x/sys/unix"

// access asks the kernel whether the effective ids may open p for mode. It calls faccessat2 itself because x/sys's
// Faccessat falls back to mode bits, which ignore ACLs, so the caller answers yes on ENOSYS and EPERM instead.
func access(p string, mode uint32) error {
	return unix.Faccessat2(unix.AT_FDCWD, p, mode, unix.AT_EACCESS)
}
