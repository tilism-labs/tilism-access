// Package procgroup ends the process group that a child leads, so that a grandchild of a program the harness started does not
// outlive it. The group is signalled only before the child is collected, because after that the kernel may give its pid to a
// stranger's group.
package procgroup

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
)

var ErrKill = errors.New("kill the process group")

// Signal is the default kill of a process group. A group that is already empty is a success, since the purpose of a kill is
// that no member is left.
func Signal(pgid int, sig syscall.Signal) error {
	if err := syscall.Kill(-pgid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// Group is the process group of a started cmd that leads its own, so that its pid is the group's id. Exactly 1 goroutine
// calls [Group.Reap], which collects the child, and any goroutine may call [Group.Signal].
type Group struct {
	cmd  *exec.Cmd
	pid  int
	kill func(pgid int, sig syscall.Signal) error

	mu        sync.Mutex // orders the collection against every signal
	collected bool       // the child is being collected, so its pid no longer pins the group's id
}

// New is the group that the started cmd leads. kill sends a signal to a group, and a test replaces it; a nil kill is
// [Signal].
func New(cmd *exec.Cmd, kill func(pgid int, sig syscall.Signal) error) *Group {
	if kill == nil {
		kill = Signal
	}
	return &Group{cmd: cmd, pid: cmd.Process.Pid, kill: kill}
}

// Signal sends sig to the group, and sends nothing once the child is being collected, because the group's id may be a
// stranger's by then.
func (g *Group) Signal(sig syscall.Signal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.collected {
		return nil
	}
	return g.kill(g.pid, sig)
}

// Reap waits until the child has exited, kills its group, and only then collects the child, and it returns what cmd.Wait
// returns, joined with [ErrKill] when it could not kill the group. The kill comes before the collection because until then
// the unreaped child pins the id, so the signal reaches only this child's own group.
func (g *Group) Reap() error {
	if err := waitExited(g.pid); err != nil {
		g.markCollected()
		_ = g.cmd.Process.Kill()
		_ = g.cmd.Wait()
		return fmt.Errorf("wait for pid %d to exit: %w", g.pid, err)
	}
	g.mu.Lock()
	killErr := g.kill(g.pid, syscall.SIGKILL)
	g.collected = true
	g.mu.Unlock()
	waitErr := g.cmd.Wait()
	if killErr != nil {
		return errors.Join(fmt.Errorf("%w: %w", ErrKill, killErr), waitErr)
	}
	return waitErr
}

func (g *Group) markCollected() {
	g.mu.Lock()
	g.collected = true
	g.mu.Unlock()
}
