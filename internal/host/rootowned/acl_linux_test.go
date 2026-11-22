package rootowned

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPlatformACLReadsTheACLThatTheKernelKeeps(t *testing.T) {
	f := file(t, t.TempDir(), 0o640)
	const undefined = 0xffffffff
	uid := uint32(os.Getuid() + 1) //nolint:gosec // G115: a test uid fits
	value := xattrOf([3]uint32{0x01, 6, undefined}, [3]uint32{xattrUser, 6, uid}, [3]uint32{0x04, 4, undefined},
		[3]uint32{xattrMask, 6, undefined}, [3]uint32{0x20, 0, undefined})
	if err := unix.Lsetxattr(f, xattrACL, value, 0); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("this filesystem keeps no ACLs: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	got, err := platformACL(f, nil)
	want := []aclEntry{{who: aclUser, id: int(uid), write: true}, {who: aclMask, id: undefined, write: true}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("platformACL = %+v, %v; want %+v", got, err, want)
	}
}
