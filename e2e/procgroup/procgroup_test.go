//go:build linux

package procgroup

import (
	"fmt"
	"os/exec"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const cldExited = 1

func startLeader(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 0")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// The group is signalled once, and only while the child is exited and uncollected, because after it is collected a
// stranger may hold its pid.
func TestReapKillsTheGroupOnceWhileTheChildIsExitedAndUncollected(t *testing.T) {
	cmd := startLeader(t)
	var states []string
	g := New(cmd, func(pgid int, sig syscall.Signal) error {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pgid, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil)
		states = append(states, fmt.Sprintf("%v, code %d", err, info.Code))
		return Signal(pgid, sig)
	})
	if err := g.Reap(); err != nil {
		t.Fatalf("Reap = %v, want a clean exit", err)
	}
	if want := []string{fmt.Sprintf("<nil>, code %d", cldExited)}; !slices.Equal(states, want) {
		t.Errorf("the group was killed with the child in states %q, want %q: once, with the child exited and uncollected", states, want)
	}
}

// A signal after the collection could reach a group that a stranger leads.
func TestSignalSendsNothingOnceTheChildIsCollected(t *testing.T) {
	cmd := startLeader(t)
	var sent []syscall.Signal
	g := New(cmd, func(_ int, sig syscall.Signal) error {
		sent = append(sent, sig)
		return nil
	})
	if err := g.Reap(); err != nil {
		t.Fatalf("Reap = %v, want a clean exit", err)
	}
	if err := g.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal = %v, want nil", err)
	}
	if want := []syscall.Signal{syscall.SIGKILL}; !slices.Equal(sent, want) {
		t.Errorf("the group got the signals %v, want %v: the kill in Reap and nothing after it", sent, want)
	}
}
