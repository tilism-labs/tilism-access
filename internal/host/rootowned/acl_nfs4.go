package rootowned

import (
	"encoding/binary"
	"fmt"
	"slices"
)

// The layout of FreeBSD's struct acl, which __acl_get_link fills. The kernel's struct has no brand, so the tags say what
// the entries are, and every FreeBSD target is little-endian.
const (
	aclMaxEntries  = 254
	aclHeaderBytes = 24
	aclEntryBytes  = 16
	aclStructBytes = aclHeaderBytes + aclMaxEntries*aclEntryBytes
)

// The write permissions are those that let the holder change the entry or what it holds: write_data, append_data,
// delete_child, delete, write_acl and write_owner.
const (
	nfs4UserObj     = 0x01
	nfs4User        = 0x02
	nfs4GroupObj    = 0x04
	nfs4Group       = 0x08
	nfs4Everyone    = 0x40
	nfs4Allow       = 0x100
	nfs4Deny        = 0x200
	nfs4InheritOnly = 0x08
	nfs4WritePerms  = 0x10 | 0x20 | 0x100 | 0x800 | 0x2000 | 0x4000
	nfs4Unread      = "under an NFSv4 ACL that cannot be read"
)

var nfs4Tags = []uint32{nfs4UserObj, nfs4User, nfs4GroupObj, nfs4Group, nfs4Everyone}

// nfs4Problem says why b, a struct acl that __acl_get_link filled, lets someone other than root change the entry ("" if
// it does not). An allow entry that grants a write counts unless it is owner@ or names a root uid, and anything that
// does not read as such an ACL counts too, since what cannot be read is not known safe.
func nfs4Problem(b []byte) string {
	le := binary.LittleEndian
	if len(b) != aclStructBytes || le.Uint32(b) != aclMaxEntries || le.Uint32(b[4:]) > aclMaxEntries {
		return nfs4Unread
	}
	for i := range int(le.Uint32(b[4:])) {
		e := b[aclHeaderBytes+i*aclEntryBytes:]
		tag, id, perm, kind, flags := le.Uint32(e), le.Uint32(e[4:]), le.Uint32(e[8:]), le.Uint16(e[12:]), le.Uint16(e[14:])
		switch {
		case !slices.Contains(nfs4Tags, tag) || kind != nfs4Allow && kind != nfs4Deny:
			return nfs4Unread
		case kind == nfs4Deny, flags&nfs4InheritOnly != 0, perm&nfs4WritePerms == 0:
		case tag == nfs4UserObj, tag == nfs4User && rootUID(int(id)):
		case tag == nfs4User:
			return fmt.Sprintf("writable by uid %d through its ACL", id)
		default:
			return "writable by a group or by everyone through its ACL"
		}
	}
	return ""
}
