package sessions

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// scopeBound is the time that all the scope kills of 1 call share, so that a hung systemctl cannot hold up the signals to
// the connections after it. It is a variable only so that export_test.go can shorten it.
var scopeBound = 30 * time.Second

// runsSshd is whether pid runs the file of sshd or sshd-session, not whether its title says so.
func runsSshd(k Killer, pid int) bool {
	return k.RunsProgram("sshd", pid) || k.RunsProgram("sshd-session", pid)
}

// endConnections ends each connection of ending and returns how many it ended: it kills the logind scope when the
// connection is its only sshd, then sends its sshd processes SIGKILL. Since pids are reused, it lists processes again and
// acts only on one still the same (pid, uid and start) and still an sshd of its connection. A scope that holds another
// sshd is not killed and is a danger line.
func endConnections(ctx context.Context, procs platform.Processes, k Killer, ending []connection) (int, []string, error) {
	if len(ending) == 0 {
		return 0, nil, nil
	}
	fresh, err := procs.List(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("sessions: list processes before ending %d sessions: %w", len(ending), err)
	}
	t := index(fresh)
	scopeCtx, cancel := context.WithTimeout(ctx, scopeBound)
	defer cancel()
	var errs []error
	var dangers []string
	ended, cut := 0, 0
	for _, c := range ending {
		killed := false
		unit, cgroup, inScope := connectionScope(t, c.top)
		other := 0
		if inScope {
			other = t.otherSshd(cgroup, c, func(pid int) bool { return runsSshd(k, pid) })
		}
		switch {
		case !inScope:
		case other != 0:
			dangers = append(dangers, fmt.Sprintf("%s holds sshd process %d besides the connection that ended, so only that connection's sshd processes were ended and the account's other processes in the scope were not", unit, other))
		case scopeCtx.Err() != nil:
			cut++
		default:
			if out, err := k.Combined(killScope(scopeCtx, unit)); err != nil {
				errs = append(errs, fmt.Errorf("sessions: end scope %s: %w: %s", unit, err, canon.Quote(out)))
			} else {
				killed = true
			}
		}
		n, signalErrs := signalSshd(k, t, c)
		errs = append(errs, signalErrs...)
		if n > 0 || killed {
			ended++
		}
	}
	if cut > 0 {
		errs = append(errs, fmt.Errorf("sessions: %d scope kills were not run, because the %v that they share was spent", cut, scopeBound))
	}
	return ended, dangers, errors.Join(errs...)
}

// connectionScope is the logind session scope, and its cgroup, of the connection whose privileged process was top at the
// scan, when the fresh table still has that process (same pid and start) as a privileged sshd process in such a scope.
func connectionScope(t table, top platform.Proc) (unit, cgroup string, ok bool) {
	now, found := t.byPID[top.PID]
	if !found || !same(now, top) || !t.isTop(now) {
		return "", "", false
	}
	unit, ok = scopeOf(now.Cgroup)
	return unit, now.Cgroup, ok
}

// ScopeKillArgv is the program and arguments that kill every process of the session scope unit, such as session-5.scope.
// It is exported so that the test that runs a real logind runs the argv that Enforce does.
func ScopeKillArgv(unit string) []string {
	return []string{"systemctl", "kill", "--signal=SIGKILL", unit}
}

// killScope is the command of [ScopeKillArgv]. SIGKILL cannot be caught, and systemd uses cgroup.kill where the kernel
// has it.
func killScope(ctx context.Context, unit string) runner.Cmd {
	argv := ScopeKillArgv(unit)
	return runner.Cmd{Ctx: ctx, Name: argv[0], Args: argv[1:]}
}

func signalSshd(k Killer, t table, c connection) (int, []error) {
	var errs []error
	n := 0
	for _, seen := range c.sshd {
		now, ok := t.byPID[seen.PID]
		if !ok || !same(now, seen) || !isConn(now) || now.UID != seen.UID {
			continue
		}
		if top, _ := t.topOf(now); !same(top, c.top) {
			continue
		}
		switch err := k.Kill(programOf(now), now.PID, syscall.SIGKILL); {
		case err == nil:
			n++
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ESRCH):
		default:
			errs = append(errs, fmt.Errorf("sessions: end sshd process %d: %w", now.PID, err))
		}
	}
	return n, errs
}

// same is whether a and b are one process. A pid is reused, so the start says which one it is now.
func same(a, b platform.Proc) bool { return a.PID == b.PID && a.Start.Equal(b.Start) }
