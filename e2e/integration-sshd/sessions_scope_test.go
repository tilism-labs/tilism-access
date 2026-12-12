package integrationsshd

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/host/sessions"
)

// The row runs [sessions.ScopeKillArgv] on the scope of a real login and not Enforce, because Enforce kills only a scope whose cgroup path
// starts at user.slice, and an integration-sshd container's sessions start in system.slice/docker-<id>.scope.

const (
	// detachedChild starts a sleep in a session of its own, with its input and outputs closed so that the login ends
	// without it, and prints its pid. The shell does not fork setsid when it runs it in the background, so the pid is the
	// sleep's.
	detachedChild = "setsid sleep 600 </dev/null >/dev/null 2>&1 & echo $!"
	childWait     = 30 * time.Second
)

var sessionScope = regexp.MustCompile(`(?m)^0::(?:/.*)?/user\.slice/user-[0-9]+\.slice/(session-c?[0-9]+\.scope)$`)

func TestIntegrationSshdARealScopeKillEndsTheSetsidChildOfASession(t *testing.T) {
	citier.Require(t)
	eachRowWhere(t, func(tr traits) bool { return !tr.noPAM }, func(t *testing.T, r *rig) {
		r.land()
		login := r.cert(r.admin, r.principal(fixture.Account))
		res := r.loginAs("scope", login, false, running(detachedChild))
		if res.Exit != exitLogin {
			r.fatalf("the login that starts the child exited %d, want %d:\n%s", res.Exit, exitLogin, res.Combined())
		}
		fields := strings.Fields(string(res.Stdout))
		if len(fields) == 0 {
			r.fatalf("the login printed no pid:\n%s", res.Combined())
		}
		pid, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			r.fatalf("the login's last word is %q, want the child's pid: %v", fields[len(fields)-1], err)
		}

		r.requireSessionLeaderSleep(pid)
		unit := r.scopeOf(pid)
		r.must(lab.Cmd{Argv: sessions.ScopeKillArgv(unit)})
		r.requireEnded(pid, unit)
	})
}

type process struct {
	comm    string
	state   byte
	session int
}

func (h *host) stat(pid int) (p process, ok bool) {
	h.t.Helper()
	res := h.try(lab.Cmd{Argv: []string{"cat", "/proc/" + strconv.Itoa(pid) + "/stat"}})
	if res.Exit != 0 {
		return process{}, false
	}
	// The name is in parentheses and may hold spaces and parentheses, so the fields after it start at the last ")".
	text := string(res.Stdout)
	open, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 0 || end < open {
		h.fatalf("/proc/%d/stat is %q, which has no process name", pid, text)
	}
	rest := strings.Fields(text[end+1:])
	if len(rest) < 4 || len(rest[0]) != 1 {
		h.fatalf("/proc/%d/stat is %q, which has no session", pid, text)
	}
	session, err := strconv.Atoi(rest[3])
	if err != nil {
		h.fatalf("/proc/%d/stat is %q, whose session is no number", pid, text)
	}
	return process{comm: text[open+1 : end], state: rest[0][0], session: session}, true
}

func (h *host) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(childWait)
	for !cond() {
		if time.Now().After(deadline) {
			h.fatalf("%s did not come about in %s", what, childWait)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (h *host) requireSessionLeaderSleep(pid int) {
	h.t.Helper()
	h.waitFor("a sleep that leads its own session", func() bool {
		p, ok := h.stat(pid)
		return ok && p.comm == "sleep" && p.session == pid
	})
}

func (h *host) scopeOf(pid int) string {
	h.t.Helper()
	cgroup := string(h.must(lab.Cmd{Argv: []string{"cat", "/proc/" + strconv.Itoa(pid) + "/cgroup"}}))
	m := sessionScope.FindStringSubmatch(cgroup)
	if m == nil {
		h.fatalf("the child %d is in cgroup %q, which is no logind session scope, so pam_systemd made none for the login", pid, strings.TrimSpace(cgroup))
	}
	return m[1]
}

func (h *host) requireEnded(pid int, unit string) {
	h.t.Helper()
	h.waitFor("the end of the child "+strconv.Itoa(pid)+" after the kill of "+unit, func() bool {
		p, ok := h.stat(pid)
		return !ok || p.state == 'Z'
	})
}
