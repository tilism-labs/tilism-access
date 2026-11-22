package rootowned

import (
	"fmt"
	"syscall"
)

// localTypes is every statfs f_fstypename whose owners and modes the kernel keeps itself. It is an allowlist: a name
// that is not here is refused, which includes fusefs, nfs and smbfs, whose server or daemon may report any owner it
// likes.
var localTypes = map[string]bool{
	"ufs":   true,
	"zfs":   true,
	"tmpfs": true,
}

// kernelTypes is every f_fstypename whose files the kernel makes up, so that root writing one gives nobody a file to
// run.
var kernelTypes = map[string]bool{"procfs": true, "linprocfs": true, "linsysfs": true, "devfs": true}

// platformFSProblem asks statfs about p, which must exist and not be a symlink. A filesystem it cannot identify, or
// that is not on the allowlist, is refused, since what cannot be seen is not known safe.
func platformFSProblem(p string) string {
	name, err := fstypeName(p)
	if err != nil {
		return fmt.Sprintf("cannot be examined: %v", err)
	}
	return fstypeProblem(name)
}

func platformKernelFS(p string) bool {
	name, err := fstypeName(p)
	return err == nil && kernelTypes[name]
}

func platformProcFS(p string) bool {
	name, err := fstypeName(p)
	return err == nil && name == "procfs"
}

func fstypeName(p string) (string, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return "", err
	}
	name := make([]byte, 0, len(st.Fstypename))
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c)) //nolint:gosec // G115: the element is a char of the name, signed or not by architecture
	}
	return string(name), nil
}

func fstypeProblem(name string) string {
	if localTypes[name] {
		return ""
	}
	return fmt.Sprintf("is on a filesystem of type %q, which is not a local one whose owners the kernel keeps", name)
}
