package readagent

import "golang.org/x/sys/unix"

// closeMemory refuses a debugger's attach to the process, so that another process of the same user can't read its memory.
// PT_DENY_ATTACH also ends a process that a debugger has already attached to, so no tracer can predate it.
func closeMemory() error { return unix.PtraceDenyAttach() }
