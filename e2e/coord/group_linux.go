package coord

import "syscall"

// groupAttr puts a child in its own process group, and has the kernel kill it when the test binary dies, so that a run
// that Go's timeout ended leaves no coordinator behind.
func groupAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
