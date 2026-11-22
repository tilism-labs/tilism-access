package rootowned

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
)

func xattrOf(entries ...[3]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, xattrVersion)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0])) //nolint:gosec // G115: the fixture's tags fit
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1])) //nolint:gosec // G115: and so do its permissions
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

func TestAnACLGrantsAWriteOnlyByAnEntryOfTheAccount(t *testing.T) {
	const gid, owningGID = 2001, 3001
	uid := rootownedtest.OtherUID()
	a := Account{UID: uid, GIDs: []int{gid, owningGID}}
	id := uint32(uid) //nolint:gosec // G115: a test uid fits
	ids := strings.NewReplacer("{uid}", strconv.Itoa(uid), "{gid}", strconv.Itoa(gid))
	facl := func(text string) func() ([]aclEntry, error) {
		return func() ([]aclEntry, error) { return parseFACL(ids.Replace(text)) }
	}
	xattr := func(b []byte) func() ([]aclEntry, error) {
		return func() ([]aclEntry, error) { return parseXattrACL(b) }
	}
	for _, c := range []struct {
		name    string
		parse   func() ([]aclEntry, error)
		want    bool
		wantErr bool
	}{
		{"an xattr entry for the account's uid with write", xattr(xattrOf([3]uint32{xattrUser, 6, id}, [3]uint32{xattrMask, 7, 0})), true, false},
		{"an xattr entry for 1 of its gids with write", xattr(xattrOf([3]uint32{xattrGroup, 2, gid})), true, false},
		{"an xattr entry whose write the mask takes away", xattr(xattrOf([3]uint32{xattrUser, 6, id}, [3]uint32{xattrMask, 5, 0})), false, false},
		{"an xattr entry for another uid", xattr(xattrOf([3]uint32{xattrUser, 7, id + 1})), false, false},
		{"an xattr that is not a whole number of entries", xattr(xattrOf([3]uint32{xattrUser, 7, id})[:9]), false, true},
		{"a POSIX.1e getfacl entry with write", facl("user::rw-\nuser:{uid}:rw-\nmask::rwx\nother::r--\n"), true, false},
		{"a POSIX.1e getfacl entry whose write the mask takes away", facl("user:{uid}:rwx\t# effective: r-x\nmask::r-x\n"), false, false},
		{"an NFSv4 entry that allows the account to append", facl("user:{uid}:--xp----------:-------:allow\n"), true, false},
		{"an NFSv4 entry for everyone that allows a write", facl("everyone@:-w------------:-------:allow\n"), true, false},
		{"an NFSv4 entry for the owning group, which the account is in", facl("group@:rw------------:-------:allow\n"), true, false},
		{"an NFSv4 entry that denies, or only passes to new entries", facl("user:{uid}:rw------------:-------:deny\ngroup:{gid}:rw------------:fdi----:allow\n"), false, false},
		{"a getfacl entry whose id is not a number", facl("user:alice:rwx\n"), false, true},
		{"a getfacl line of neither form", facl("user:{uid}\n"), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			entries, err := c.parse()
			if (err != nil) != c.wantErr || a.aclWrites(entries, owningGID) != c.want {
				t.Fatalf("entries %+v, err %v; want a write %v, an error %v", entries, err, c.want, c.wantErr)
			}
		})
	}
}

func aclStructOf(count uint32, entries ...[5]uint32) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, aclMaxEntries)
	b = le.AppendUint32(b, count)
	b = append(b, make([]byte, aclHeaderBytes-8)...)
	for _, e := range entries {
		b = le.AppendUint32(le.AppendUint32(le.AppendUint32(b, e[0]), e[1]), e[2])
		b = le.AppendUint16(le.AppendUint16(b, uint16(e[3])), uint16(e[4])) //nolint:gosec // G115: the fixture's type and flags fit
	}
	return append(b, make([]byte, aclStructBytes-len(b))...)
}

func TestNFS4ProblemFindsAWriteForSomeoneOtherThanRoot(t *testing.T) {
	const ownerWrites, readExec = 0x10 | 0x20 | 0x2000 | 0x4000 | 0x1 | 0x8, 0x1 | 0x8
	trivial := [][5]uint32{{nfs4UserObj, 0, ownerWrites, nfs4Allow, 0}, {nfs4GroupObj, 0, readExec, nfs4Allow, 0}, {nfs4Everyone, 0, readExec, nfs4Allow, 0}}
	full := make([][5]uint32, aclMaxEntries)
	for i := range full {
		full[i] = [5]uint32{nfs4Everyone, 0, readExec, nfs4Allow, 0}
	}
	uid := rootownedtest.OtherUID()
	for _, c := range []struct {
		name string
		acl  []byte
		want string
	}{
		{"a trivial ACL", aclStructOf(3, trivial...), ""},
		{"an entry that lets a user other than root write", aclStructOf(4, append(trivial, [5]uint32{nfs4User, uint32(uid), 0x10, nfs4Allow, 0})...), fmt.Sprintf("uid %d", uid)}, //nolint:gosec // G115: a test uid fits
		{"a count above acl_maxcnt, after a full table of entries that grant nothing", aclStructOf(aclMaxEntries+1, full...), "cannot be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := nfs4Problem(c.acl); c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Errorf("nfs4Problem = %q; want %q", got, c.want)
			}
		})
	}
}
