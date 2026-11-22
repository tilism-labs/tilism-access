//go:build unix

package report

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// openLog opens the log read-only without following a link in its last component, waiting on a pipe or taking a controlling terminal, and checks by fstat that it is a regular file. A
// path swapped for another kind of file gives an error and never a read.
func openLog(path string) (f *os.File, size int64, ino uint64, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, 0, err
	}
	f = os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%s is not a regular file", path)
		}
		return nil, 0, 0, err
	}
	return f, st.Size, st.Ino, nil
}
