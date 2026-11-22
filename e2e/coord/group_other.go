//go:build !linux

package coord

import "syscall"

// groupAttr puts a child in its own process group. Pdeathsig is Linux's, so elsewhere a run that is killed leaves its
// coordinator running.
func groupAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
