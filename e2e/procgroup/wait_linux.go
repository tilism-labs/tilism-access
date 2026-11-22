package procgroup

import "golang.org/x/sys/unix"

// waitExited blocks until the child pid has exited and leaves it uncollected, so its pid still names the process group that
// it led. The caller collects it with cmd.Wait.
func waitExited(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			return err
		}
	}
}
