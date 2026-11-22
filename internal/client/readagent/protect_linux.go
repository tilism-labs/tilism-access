package readagent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// closeMemory makes the process undumpable, so that another process of the same user can't read its memory through
// /proc/PID/mem or ptrace it. A tracer that attached before the prctl stays attached, so closeMemory then refuses to go on
// if /proc/self/status names one.
func closeMemory() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	return tracerFault(status)
}

// tracerFault is an error when status shows a tracer attached to the process, and also when it does not say, because what
// cannot be seen is not known safe.
func tracerFault(status []byte) error {
	for _, line := range bytes.Split(status, []byte("\n")) {
		value, ok := bytes.CutPrefix(line, []byte("TracerPid:"))
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(string(bytes.TrimSpace(value)))
		switch {
		case err != nil:
			return fmt.Errorf("readagent: unreadable TracerPid %q", value)
		case pid != 0:
			return fmt.Errorf("readagent: process %d is tracing the holder", pid)
		}
		return nil
	}
	return errors.New("readagent: no TracerPid in /proc/self/status")
}
