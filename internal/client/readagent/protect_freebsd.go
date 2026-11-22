//go:build freebsd

package readagent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	pPID                = 0
	procTraceCtl        = 7
	procTraceCtlDisable = 2
)

// closeMemory refuses ptrace and ktrace of the process, so that another process of the same user can't read its memory.
// golang.org/x/sys/unix does not wrap procctl(PROC_TRACE_CTL), so this file makes the raw call itself through unsafe,
// the only one the module allows here.
func closeMemory() error {
	disable := int32(procTraceCtlDisable)
	_, _, errno := unix.Syscall6(unix.SYS_PROCCTL, pPID, uintptr(unix.Getpid()), procTraceCtl, uintptr(unsafe.Pointer(&disable)), 0, 0)
	if errno != 0 {
		return fmt.Errorf("procctl PROC_TRACE_CTL_DISABLE: %w", errno)
	}
	return nil
}
