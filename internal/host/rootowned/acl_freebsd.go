//go:build freebsd

package rootowned

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// platformACL reads the access ACL of the entry at p with getfacl, and only when the statfs flags of its filesystem say
// that it has ACLs. A failed statfs or getfacl, or no getfacl to run, is an error, so that it fails closed.
func platformACL(p string, getfacl func(string) ([]byte, error)) ([]aclEntry, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return nil, fmt.Errorf("statfs: %w", err)
	}
	if st.Flags&(unix.MNT_ACLS|unix.MNT_NFS4ACLS) == 0 {
		return nil, nil
	}
	if getfacl == nil {
		return nil, errors.New("its filesystem has ACLs and there is no getfacl to read them with")
	}
	out, err := getfacl(p)
	if err != nil {
		return nil, fmt.Errorf("getfacl: %w", err)
	}
	return parseFACL(string(out))
}

const aclTypeNFS4 = 4

// platformACLProblem says why the NFSv4 ACL of the entry at p lets someone other than root write it ("" if it does not,
// or if its filesystem has no NFSv4 ACLs). A POSIX.1e ACL is not read, since its mask is the group bits, and a failed
// statfs or read is a problem, since what cannot be read is not known safe.
func platformACLProblem(p string) string {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return "under an ACL that cannot be read: statfs: " + err.Error()
	}
	if st.Flags&unix.MNT_NFS4ACLS == 0 {
		return ""
	}
	name, err := unix.BytePtrFromString(p)
	if err != nil {
		return "under an ACL that cannot be read: " + err.Error()
	}
	b := make([]byte, aclStructBytes)
	binary.LittleEndian.PutUint32(b, aclMaxEntries)
	//nolint:gosec // G103: the 1 raw call of host code (runner's seam_test.go, rawCallExempt), which only reads into b
	_, _, errno := unix.Syscall(unix.SYS___ACL_GET_LINK, uintptr(unsafe.Pointer(name)), aclTypeNFS4, uintptr(unsafe.Pointer(&b[0])))
	if errno != 0 {
		return "under an ACL that cannot be read: __acl_get_link: " + errno.Error()
	}
	return nfs4Problem(b)
}
