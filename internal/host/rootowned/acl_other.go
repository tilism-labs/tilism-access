//go:build !linux && !freebsd

package rootowned

import "errors"

// platformACL fails closed until the platform's own port can read an ACL.
func platformACL(string, func(string) ([]byte, error)) ([]aclEntry, error) {
	return nil, errors.New("ACLs are not read on this platform yet")
}

func platformACLProblem(string) string { return "under an ACL that is not read on this platform yet" }
