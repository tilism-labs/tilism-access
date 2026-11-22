package sessions

import (
	"regexp"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

// authPath is the name that OpenSSH gives an ExposeAuthInfo file, /tmp/sshauth. with 15 letters and digits. The owner of
// a process chose its SSH_USER_AUTH, so only a path of this form is read, and a planted one cannot make root open a
// device, a pipe or a file of another place.
var authPath = regexp.MustCompile(`^/tmp/sshauth\.[A-Za-z0-9]{15}$`)

// sessionScope is the cgroup of a logind session, the scope that pam_systemd makes for a login. It is anchored at both
// ends, so that no cgroup of another shape names a unit to kill: not sshd's own service, nor a container's session in
// system.slice.
var sessionScope = regexp.MustCompile(`^/user\.slice/user-[0-9]+\.slice/(session-c?[0-9]+\.scope)$`)

func scopeOf(cgroup string) (unit string, ok bool) {
	m := sessionScope.FindStringSubmatch(cgroup)
	if m == nil {
		return "", false
	}
	return m[1], true
}

const (
	// maxCarried bounds the paths read for one connection. A real session carries one, so more is the account's own
	// doing, and the rest are not read.
	maxCarried = 16
	// maxDepth bounds the walk up from a process. A parent chain cannot loop, but the list is not one snapshot, so
	// a reused pid can make it.
	maxDepth = 256
)

type connection struct {
	top   platform.Proc
	sshd  []platform.Proc
	paths []string
	// children is how many processes below the connection are the session's, and carried is whether any of them has an
	// SSH_USER_AUTH of sshd's form. A process that runs the file of sshd or sshd-session is not the session's, whatever
	// its title says.
	children int
	carried  bool
}

// isConn is a per-connection sshd process, on the privileged or the user's side, and not the listener. Any process can
// set its own title, so the name proves nothing alone: the privileged one must also be root's, and Kill checks the
// file.
func isConn(p platform.Proc) bool {
	return (strings.HasPrefix(p.Cmd, "sshd: ") || strings.HasPrefix(p.Cmd, "sshd-session: ")) && !strings.Contains(p.Cmd, "[listener]")
}

// programOf is the name of the file that an sshd connection process runs, from its title: sshd-session on OpenSSH 9.8
// and later, and sshd before. A title can be set by the account, so Kill checks the file and a wrong name only refuses.
func programOf(p platform.Proc) string {
	if strings.HasPrefix(p.Cmd, "sshd-session: ") {
		return "sshd-session"
	}
	return "sshd"
}

type table struct {
	byPID map[int]platform.Proc
	kids  map[int][]int
}

func index(list []platform.Proc) table {
	t := table{byPID: make(map[int]platform.Proc, len(list)), kids: map[int][]int{}}
	for _, p := range list {
		t.byPID[p.PID] = p
		t.kids[p.PPID] = append(t.kids[p.PPID], p.PID)
	}
	return t
}

// topOf is the highest root-owned sshd connection process among p and its ancestors. The highest wins, so that a root
// process in a session titled like sshd does not stand for the connection.
func (t table) topOf(p platform.Proc) (platform.Proc, bool) {
	var top platform.Proc
	found := false
	seen := map[int]bool{}
	for q, ok := p, true; ok && !seen[q.PID] && len(seen) < maxDepth; q, ok = t.byPID[q.PPID] {
		seen[q.PID] = true
		if isConn(q) && q.UID == 0 {
			top, found = q, true
		}
	}
	return top, found
}

func (t table) isTop(p platform.Proc) bool {
	if !isConn(p) || p.UID != 0 {
		return false
	}
	top, _ := t.topOf(p)
	return top.PID == p.PID
}

// otherSshd is the lowest pid of root's processes in cgroup that run the file of sshd or sshd-session and are no part of
// c, and 0 when there is none. A title never counts, because an account can give any process the title of sshd and so keep
// its own session's scope from being killed.
func (t table) otherSshd(cgroup string, c connection, runsSshd func(pid int) bool) int {
	lowest := 0
	for _, p := range t.byPID {
		if p.Cgroup != cgroup || p.UID != 0 || (lowest != 0 && p.PID > lowest) || slices.ContainsFunc(c.sshd, func(q platform.Proc) bool { return q.PID == p.PID }) {
			continue
		}
		if runsSshd(p.PID) {
			lowest = p.PID
		}
	}
	return lowest
}

func (t table) sshdOf(top platform.Proc) []platform.Proc {
	out := []platform.Proc{top}
	seen := map[int]bool{top.PID: true}
	for i := 0; i < len(out); i++ {
		for _, kid := range t.kids[out[i].PID] {
			if q := t.byPID[kid]; !seen[kid] && isConn(q) {
				seen[kid] = true
				out = append(out, q)
			}
		}
	}
	slices.SortFunc(out, func(a, b platform.Proc) int { return a.PID - b.PID })
	return out
}

// find is every connection in the list, in the order of the privileged processes' pids, with the auth files that the
// processes below each carry in SSH_USER_AUTH. A process that descends from no privileged sshd is left out.
func find(list []platform.Proc, runsSshd func(pid int) bool) []connection {
	t := index(list)
	byTop := map[int]*connection{}
	var found []*connection
	for _, p := range list {
		top, ok := t.topOf(p)
		if !ok {
			continue
		}
		c := byTop[top.PID]
		if c == nil {
			c = &connection{top: top, sshd: t.sshdOf(top)}
			byTop[top.PID] = c
			found = append(found, c)
		}
		// sshd's own are the privileged process and its direct child, which the account cannot start. A process deeper
		// down is the account's whatever its title says, unless it runs sshd's file.
		formed := authPath.MatchString(p.Auth)
		if p.PID != top.PID && p.PPID != top.PID && !runsSshd(p.PID) {
			c.children++
			c.carried = c.carried || formed
		}
		if formed && len(c.paths) < maxCarried && !slices.Contains(c.paths, p.Auth) {
			c.paths = append(c.paths, p.Auth)
		}
	}
	slices.SortFunc(found, func(a, b *connection) int { return a.top.PID - b.top.PID })
	out := make([]connection, 0, len(found))
	for _, c := range found {
		slices.Sort(c.paths)
		out = append(out, *c)
	}
	return out
}
