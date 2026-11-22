package rootowned

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const xattrACL = "system.posix_acl_access"

// platformACLProblem is "" for every entry: a POSIX ACL that grants a write to a named user or group puts the write in
// the group bits through its mask, which unsafeEntry already refuses.
func platformACLProblem(string) string { return "" }

// platformACL reads the access ACL of the entry at p, which is never a link: none when it has no ACL or its filesystem
// has none, and an error when the read fails, so that it fails closed.
func platformACL(p string, _ func(string) ([]byte, error)) ([]aclEntry, error) {
	n, err := unix.Lgetxattr(p, xattrACL, nil)
	if err == nil && n > 0 {
		b := make([]byte, n)
		if n, err = unix.Lgetxattr(p, xattrACL, b); err == nil {
			return parseXattrACL(b[:n])
		}
	}
	switch {
	case err == nil, errors.Is(err, unix.ENODATA), errors.Is(err, unix.EOPNOTSUPP):
		return nil, nil
	default:
		return nil, fmt.Errorf("lgetxattr %s: %w", xattrACL, err)
	}
}
