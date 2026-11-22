package rootowned

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type aclWho int

const (
	aclUser aclWho = iota
	aclGroup
	aclMask
	aclOwningGroup
	aclEveryone
)

type aclEntry struct {
	who   aclWho
	id    int
	write bool
}

// aclWrites is whether entries grant the account a write: a named entry for its uid or 1 of its gids with the write
// bit, which the mask must have too, or an NFSv4 entry for everyone or for the owning group gid. The owner's,
// owning-group and other POSIX entries are not needed, since owning and the mode's bits count already.
func (a Account) aclWrites(entries []aclEntry, gid int) bool {
	mask := true
	for _, e := range entries {
		if e.who == aclMask {
			mask = e.write
		}
	}
	for _, e := range entries {
		if !e.write {
			continue
		}
		switch e.who {
		case aclUser:
			if mask && e.id == a.UID {
				return true
			}
		case aclGroup:
			if mask && slices.Contains(a.GIDs, e.id) {
				return true
			}
		case aclOwningGroup:
			if slices.Contains(a.GIDs, gid) {
				return true
			}
		case aclEveryone:
			return true
		case aclMask:
		}
	}
	return false
}

// The tags and the write bit of Linux's system.posix_acl_access xattr, which is a 4-byte version, 2, and then 8 bytes
// for each entry: tag, permissions and id, little-endian.
const (
	xattrVersion = 2
	xattrUser    = 0x02
	xattrGroup   = 0x08
	xattrMask    = 0x10
	xattrWrite   = 0x02
)

var (
	xattrWho = map[uint16]aclWho{xattrUser: aclUser, xattrGroup: aclGroup, xattrMask: aclMask}
	faclWho  = map[string]aclWho{"mask": aclMask, "group@": aclOwningGroup, "everyone@": aclEveryone}
)

// parseXattrACL reads a system.posix_acl_access value. One that is not the length or version of one is an error, so
// that an ACL that cannot be read is never taken for none.
func parseXattrACL(b []byte) ([]aclEntry, error) {
	if len(b) < 4 || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != xattrVersion {
		return nil, fmt.Errorf("its ACL is %d bytes that are not a version %d POSIX ACL", len(b), xattrVersion)
	}
	var out []aclEntry
	for e := b[4:]; len(e) > 0; e = e[8:] {
		tag, perm, id := binary.LittleEndian.Uint16(e), binary.LittleEndian.Uint16(e[2:]), binary.LittleEndian.Uint32(e[4:])
		if w, ok := xattrWho[tag]; ok {
			out = append(out, aclEntry{who: w, id: int(id), write: perm&xattrWrite != 0})
		}
	}
	return out, nil
}

// nfs4Writes are the NFSv4 permissions that let their holder change an entry or what it holds.
const nfs4Writes = "wpDdCo"

// parseFACL reads FreeBSD's `getfacl -hnq` output, POSIX.1e or NFSv4, with ids as numbers. An NFSv4 deny entry and an
// inherit-only one are left out, so that the entries can only grant more than the ACL does, and a line of neither form
// or a non-numeric id is an error.
func parseFACL(text string) ([]aclEntry, error) {
	var out []aclEntry
	for _, l := range strings.Split(text, "\n") {
		l, _, _ = strings.Cut(l, "#")
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		f := strings.Split(l, ":")
		tag, qualifier, write := f[0], "", false
		switch len(f) {
		case 3:
			qualifier, write = f[1], len(f[2]) > 1 && f[2][1] == 'w'
		case 4, 5:
			if f[len(f)-1] != "allow" || strings.Contains(f[len(f)-2], "i") {
				continue
			}
			if len(f) == 5 {
				qualifier = f[1]
			}
			write = strings.ContainsAny(f[len(f)-3], nfs4Writes)
		default:
			return nil, fmt.Errorf("getfacl printed an ACL line it cannot read: %q", l)
		}
		who, named := faclWho[tag]
		if tag == "user" || tag == "group" {
			if qualifier == "" {
				continue
			}
			id, err := strconv.Atoi(qualifier)
			if err != nil {
				return nil, errors.New("getfacl printed an ACL entry whose id is not a number: " + strconv.Quote(l))
			}
			who = aclUser
			if tag == "group" {
				who = aclGroup
			}
			out = append(out, aclEntry{who: who, id: id, write: write})
		} else if named {
			out = append(out, aclEntry{who: who, write: write})
		}
	}
	return out, nil
}
