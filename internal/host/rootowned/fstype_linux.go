package rootowned

import (
	"fmt"
	"syscall"
)

// localMagic is every statfs f_type whose owners and modes the kernel keeps itself. It is an allowlist: a type that is
// not here is refused, because a FUSE daemon, a network client, a hypervisor share or a type nobody has reviewed may
// report any owner it likes.
var localMagic = map[uint32]string{
	0xEF53:     "ext2/3/4",
	0x58465342: "xfs",
	0x9123683E: "btrfs",
	0x2fc12fc1: "zfs",
	0xF2F52010: "f2fs",
	0x01021994: "tmpfs",
	0x858458f6: "ramfs",
	0x794c7630: "overlayfs",
	0x73717368: "squashfs",
	0xE0F5E1E2: "erofs",
}

// kernelMagic is every statfs f_type whose files the kernel makes up, so that root writing one sets something in the
// kernel and gives nobody a file to run: proc, sysfs, cgroup and cgroup2.
var kernelMagic = map[uint32]bool{procfsMagic: true, 0x62656572: true, 0x27e0eb: true, 0x63677270: true}

const procfsMagic = 0x9fa0

// platformFSProblem asks statfs about p, which must exist and not be a symlink. A filesystem it cannot identify, or
// that is not on the allowlist, is refused, since what cannot be seen is not known safe.
func platformFSProblem(p string) string {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return fmt.Sprintf("cannot be examined: %v", err)
	}
	return statfsProblem(&st)
}

func platformKernelFS(p string) bool {
	var st syscall.Statfs_t
	return syscall.Statfs(p, &st) == nil && kernelMagic[uint32(st.Type)] //nolint:gosec // G115: the low 32 bits name the type, as in statfsProblem
}

func platformProcFS(p string) bool {
	var st syscall.Statfs_t
	return syscall.Statfs(p, &st) == nil && uint32(st.Type) == procfsMagic //nolint:gosec // G115: the low 32 bits name the type, as in statfsProblem
}

func statfsProblem(st *syscall.Statfs_t) string {
	// Type is int64 or int32 by architecture, and on a 32-bit kernel a magic number above 0x7fffffff is negative,
	// so only the low 32 bits name the type.
	magic := uint32(st.Type) //nolint:gosec // G115: the truncation is the point
	if _, ok := localMagic[magic]; ok {
		return ""
	}
	return fmt.Sprintf("is on a filesystem of type %#x, which is not a local one whose owners the kernel keeps", magic)
}
