package sessions_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/sessions"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var _ sessions.Killer = (*runner.Host)(nil)

const (
	mark    = 1_800_000_000
	future  = 1_900_000_000
	authA   = "/tmp/sshauth.AAAAAAAAAAAAAAA"
	inGrace = 1_700_000_110
)

func signer(n byte) ssh.Signer {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s
}

func cert(ca, key byte, serial uint64, id string, before uint64) *ssh.Certificate {
	c := &ssh.Certificate{Key: signer(key).PublicKey(), Serial: serial, CertType: ssh.UserCert, KeyId: id,
		ValidPrincipals: []string{"dev"}, ValidAfter: 1, ValidBefore: before}
	if err := c.SignCert(rand.Reader, signer(ca)); err != nil {
		panic(err)
	}
	return c
}

func authText(k ssh.PublicKey) string { return "publickey " + string(ssh.MarshalAuthorizedKey(k)) }

func proc(pid, ppid, uid int, cmd, auth string) platform.Proc {
	return platform.Proc{PID: pid, PPID: ppid, UID: uid, Cmd: cmd, Auth: auth, Start: time.Unix(1_700_000_000+int64(pid), 0)}
}

func connection(top int, auth string) []platform.Proc {
	return []platform.Proc{
		proc(top, 50, 0, "sshd: dev [priv]", ""),
		proc(top+1, top, 1000, "sshd: dev@pts/0", ""),
		proc(top+2, top+1, 1000, "-bash", auth),
	}
}

func connection98(top int, auth string) []platform.Proc {
	return []platform.Proc{
		proc(top, 50, 0, "sshd-session: dev [priv]", ""),
		proc(top+1, top, 1000, "sshd-session: dev@pts/0", ""),
		proc(top+2, top+1, 1000, "-bash", auth),
	}
}

func inCgroup(list []platform.Proc, cgroup string) []platform.Proc {
	for i := range list {
		list[i].Cgroup = cgroup
	}
	return list
}

func forwardOnly(top int) []platform.Proc { return connection(top, "")[:2] }

// exes is the program that each sshd process of list runs: sshd-session for the titles that OpenSSH 9.8 gives it, and
// sshd for the others.
func exes(list []platform.Proc) map[int]string {
	out := map[int]string{}
	for _, p := range list {
		switch {
		case strings.HasPrefix(p.Cmd, "sshd-session: "):
			out[p.PID] = "sshd-session"
		case strings.HasPrefix(p.Cmd, "sshd: "):
			out[p.PID] = "sshd"
		}
	}
	return out
}

func host(groups ...[]platform.Proc) []platform.Proc {
	out := []platform.Proc{proc(1, 0, 0, "/sbin/init", ""), proc(50, 1, 0, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "")}
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

type fakeProcs struct {
	lists    [][]platform.Proc
	listErr  []error
	files    map[string]string
	readErr  map[string]error
	calls    int
	readPIDs []int
}

func (p *fakeProcs) List(context.Context) ([]platform.Proc, error) {
	call := p.calls
	p.calls++
	if call < len(p.listErr) && p.listErr[call] != nil {
		return nil, p.listErr[call]
	}
	return p.lists[min(call, len(p.lists)-1)], nil
}

func (p *fakeProcs) ReadAuth(_ context.Context, pid int, path string) ([]byte, error) {
	p.readPIDs = append(p.readPIDs, pid)
	if err := p.readErr[path]; err != nil {
		return nil, err
	}
	for _, q := range p.lists[0] {
		if q.PID == pid && q.UID == 0 && exes(p.lists[0])[pid] != "" {
			if s, ok := p.files[path]; ok {
				return []byte(s), nil
			}
		}
	}
	return nil, fs.ErrNotExist
}

type fakeLogins struct {
	byPID map[int]report.Acceptance
	err   error
	asked map[int]time.Time
}

func (f *fakeLogins) Accepted(_ context.Context, pid int, start time.Time) (report.Acceptance, bool, error) {
	if f.asked == nil {
		f.asked = map[int]time.Time{}
	}
	f.asked[pid] = start
	a, ok := f.byPID[pid]
	return a, ok, f.err
}

type revs struct {
	keys    []bundle.KeyForm
	serials []bundle.CertSerial
	ids     []bundle.CertID
}

func (r revs) Keys() []bundle.KeyForm            { return r.keys }
func (r revs) Serials() []bundle.CertSerial      { return r.serials }
func (r revs) IDs() []bundle.CertID              { return r.ids }
func pub(n byte) ssh.PublicKey                   { return signer(n).PublicKey() }
func valid() *ssh.Certificate                    { return cert(1, 11, 7, "alice/req1", future) }
func lapsedAt(before uint64) *ssh.Certificate    { return cert(1, 11, 7, "alice/req1", before) }
func files(c *ssh.Certificate) map[string]string { return map[string]string{authA: authText(c)} }

func certLogin(c *ssh.Certificate) report.Acceptance {
	return report.Acceptance{Key: ssh.FingerprintSHA256(c.Key), Cert: true, CA: ssh.FingerprintSHA256(c.SignatureKey), ID: c.KeyId, Serial: c.Serial}
}
func keyLogin(n byte) report.Acceptance { return report.Acceptance{Key: ssh.FingerprintSHA256(pub(n))} }

func at(a report.Acceptance) map[int]report.Acceptance { return map[int]report.Acceptance{100: a} }

func TestEnforce(t *testing.T) {
	one := host(connection(100, authA))
	noFile := host(connection(100, ""))
	tampered := valid()
	tampered.ValidBefore = mark
	other := cert(1, 12, 8, "bob/req2", mark)
	expired := files(lapsedAt(mark))
	lapsed := at(certLogin(lapsedAt(mark)))
	twoConns := map[int]report.Acceptance{100: certLogin(lapsedAt(mark)), 200: keyLogin(13)}
	userSide := func(edit func(*platform.Proc)) [][]platform.Proc {
		after := host(connection(100, authA))
		edit(&after[3])
		return [][]platform.Proc{one, after}
	}
	changed := func(edit func(proc func(pid int) *platform.Proc)) [][]platform.Proc {
		first, second := host(connection(100, authA), connection(200, "")), host(connection(100, authA), connection(200, ""))
		edit(func(pid int) *platform.Proc {
			return &second[slices.IndexFunc(second, func(p platform.Proc) bool { return p.PID == pid })]
		})
		return [][]platform.Proc{first, second}
	}
	seventeen := host(connection(100, authA))
	var last string
	for i := range 17 {
		last = fmt.Sprintf("/tmp/sshauth.%015d", i)
		seventeen = append(seventeen, proc(200+i, 102, 1000, "sleep", last))
	}
	seventeenFiles := map[string]string{last: authText(lapsedAt(mark))}
	for _, c := range []struct {
		name        string
		lists       [][]platform.Proc
		files       map[string]string
		logins      map[int]report.Acceptance
		loginErr    error
		revoked     revs
		mark        uint64
		wantKills   []int
		wantDangers int
	}{
		{"a certificate that is valid", [][]platform.Proc{one}, files(valid()), at(certLogin(valid())), nil, revs{}, mark, nil, 0},
		{"a certificate that expires at the mark", [][]platform.Proc{one}, expired, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a certificate of a host that has no time mark", [][]platform.Proc{one}, expired, lapsed, nil, revs{}, 0, nil, 1},
		{"a revoked key of a certificate", [][]platform.Proc{noFile}, nil, at(certLogin(valid())), nil, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(11))}}}, mark, []int{100, 101}, 0},
		{"a revoked serial under its CA", [][]platform.Proc{noFile}, nil, at(certLogin(valid())), nil, revs{serials: []bundle.CertSerial{{CA: bundle.PrintOf(pub(1)), Serial: 7}}}, mark, []int{100, 101}, 0},
		{"a revoked ID under its CA", [][]platform.Proc{noFile}, nil, at(certLogin(valid())), nil, revs{ids: []bundle.CertID{{CA: bundle.PrintOf(pub(1)), ID: "alice/req1"}}}, mark, []int{100, 101}, 0},
		{"a revoked CA key", [][]platform.Proc{noFile}, nil, at(certLogin(valid())), nil, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(1))}}}, mark, []int{100, 101}, 0},
		{"a serial revoked under another CA", [][]platform.Proc{one}, files(valid()), at(certLogin(valid())), nil, revs{serials: []bundle.CertSerial{{CA: bundle.PrintOf(pub(2)), Serial: 7}}}, mark, nil, 0},
		{"an ID revoked under another CA", [][]platform.Proc{one}, files(valid()), at(certLogin(valid())), nil, revs{ids: []bundle.CertID{{CA: bundle.PrintOf(pub(2)), ID: "alice/req1"}}}, mark, nil, 0},
		{"a revoked plain key", [][]platform.Proc{noFile}, nil, at(keyLogin(13)), nil, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(13))}}}, mark, []int{100, 101}, 0},
		{"a plain key that is not revoked", [][]platform.Proc{noFile}, nil, at(keyLogin(13)), nil, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(12))}}}, mark, nil, 0},
		{"a revoked certificate whose auth file was rewritten to a valid one", [][]platform.Proc{one}, files(valid()), at(certLogin(cert(1, 12, 9, "mallory/req", future))), nil,
			revs{serials: []bundle.CertSerial{{CA: bundle.PrintOf(pub(1)), Serial: 9}}}, mark, []int{100, 101}, 0},
		{"a connection with no login line in the journal", [][]platform.Proc{one}, expired, nil, nil, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(11))}}}, mark, nil, 1},
		{"a log that cannot prove a login", [][]platform.Proc{one}, expired, lapsed, report.ErrClaimsOnly, revs{keys: []bundle.KeyForm{{Print: bundle.PrintOf(pub(11))}}}, mark, nil, 1},
		{"an auth file that holds another lapsed certificate than the one sshd logged", [][]platform.Proc{one}, files(other), at(certLogin(valid())), nil, revs{}, mark, []int{100, 101}, 0},
		{"an auth file that is gone", [][]platform.Proc{one}, nil, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"an auth file that is gone inside the grace of sshd's start", [][]platform.Proc{one}, nil, lapsed, nil, revs{}, inGrace, nil, 0},
		{"an auth file that is empty", [][]platform.Proc{one}, map[string]string{authA: "\n"}, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a publickey line that is cut short", [][]platform.Proc{one}, map[string]string{authA: "publickey ssh-ed25519-cert-v01@openssh.com AAAA\n"}, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a certificate whose signature does not verify", [][]platform.Proc{one}, files(tampered), at(certLogin(valid())), nil, revs{}, mark, []int{100, 101}, 0},
		{"an SSH_USER_AUTH that is a planted path is never read", [][]platform.Proc{host(connection(100, "/tmp/../etc/sshauth.A"))}, map[string]string{"/tmp/../etc/sshauth.A": authText(valid())}, at(certLogin(valid())), nil, revs{}, mark, []int{100, 101}, 0},
		{"an SSH_USER_AUTH that is not of sshd's form counts as none", [][]platform.Proc{host(connection(100, "/tmp/sshauth.short"))}, nil, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a child that runs sshd-session and carries no SSH_USER_AUTH", [][]platform.Proc{host(connection98(100, "")[:2], []platform.Proc{proc(102, 101, 1000, "sshd-session: dev@pts/0", "")})}, nil, lapsed, nil, revs{}, mark, nil, 1},
		{"more auth files than a connection reads", [][]platform.Proc{seventeen}, seventeenFiles, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a session whose processes run sshd-session", [][]platform.Proc{host(connection98(100, authA))}, expired, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a session process that carries no SSH_USER_AUTH", [][]platform.Proc{noFile}, nil, lapsed, nil, revs{}, mark, []int{100, 101}, 0},
		{"a connection with no session process to carry an auth file", [][]platform.Proc{host(forwardOnly(100))}, nil, lapsed, nil, revs{}, mark, nil, 1},
		{"an account's process that is titled like the privileged sshd",
			[][]platform.Proc{host([]platform.Proc{proc(300, 1, 1000, "-bash", ""), proc(301, 300, 1000, "sshd: root [priv]", ""), proc(302, 301, 1000, "sleep", authA)})},
			expired, map[int]report.Acceptance{301: certLogin(lapsedAt(mark))}, nil, revs{}, mark, nil, 0},
		{"a root process titled like sshd below the connection",
			[][]platform.Proc{host(connection(100, authA), []platform.Proc{proc(110, 102, 0, "sshd: x [priv]", ""), proc(111, 110, 1000, "sleep", authA)})},
			expired, map[int]report.Acceptance{100: certLogin(lapsedAt(mark)), 110: certLogin(lapsedAt(mark))}, nil, revs{}, mark, []int{100, 101}, 0},
		{"a pid whose start changed since the scan", userSide(func(p *platform.Proc) { p.Start = p.Start.Add(time.Hour) }), expired, lapsed, nil, revs{}, mark, []int{100}, 0},
		{"a pid that is another account's since the scan", userSide(func(p *platform.Proc) { p.UID = 1001 }), expired, lapsed, nil, revs{}, mark, []int{100}, 0},
		{"a pid that is not titled like sshd since the scan", userSide(func(p *platform.Proc) { p.Cmd = "sleep" }), expired, lapsed, nil, revs{}, mark, []int{100}, 0},
		{"a pid that is not below the connection since the scan", userSide(func(p *platform.Proc) { p.PPID = 1 }), expired, lapsed, nil, revs{}, mark, []int{100}, 0},
		{"a pid that is below another connection since the scan", changed(func(p func(int) *platform.Proc) { p(101).PPID, p(200).Start = 200, p(100).Start }), expired, twoConns, nil, revs{}, mark, []int{100}, 0},
		{"a privileged pid that is another process since the scan", changed(func(p func(int) *platform.Proc) { p(100).Start = p(100).Start.Add(time.Hour) }), expired, twoConns, nil, revs{}, mark, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := &fakeProcs{lists: c.lists, files: c.files}
			running := exes(c.lists[len(c.lists)-1])
			fake := &runnertest.Fake{Runs: running}
			rep, err := sessions.Enforce(t.Context(), procs, &fakeLogins{byPID: c.logins, err: c.loginErr}, fake, c.revoked, c.mark, 0)
			if err != nil {
				t.Fatalf("Enforce: %v", err)
			}
			var want strings.Builder
			for _, pid := range c.wantKills {
				fmt.Fprintf(&want, "kill %s %d %d\n", running[pid], pid, int(syscall.SIGKILL))
			}
			if got := fake.Log(); got != want.String() {
				t.Errorf("signals:\n%swant:\n%s", got, want.String())
			}
			if len(rep.Dangers) != c.wantDangers {
				t.Errorf("dangers = %q, want %d", rep.Dangers, c.wantDangers)
			}
			if wantEnded := min(len(c.wantKills), 1); rep.Ended != wantEnded {
				t.Errorf("Ended = %d, want %d", rep.Ended, wantEnded)
			}
		})
	}
}

func scopeKill(unit string) string {
	return `combined "systemctl" "kill" "--signal=SIGKILL" "` + unit + "\"\n  deadline true\n"
}

func TestEnforceKillsTheScopeOfAConnectionThatIsTheOnlySshdInIt(t *testing.T) {
	const session = "/user.slice/user-1000.slice/session-5.scope"
	const sshdOnly = "kill sshd 100 9\nkill sshd 101 9\n"
	in := func(cgroup string, extra ...platform.Proc) []platform.Proc {
		return host(inCgroup(slices.Concat(connection(100, authA), extra), cgroup))
	}
	const listenerTitle = "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"
	shared := host(inCgroup(slices.Concat(connection(100, authA), connection(200, "")), session))
	replaced := in(session)
	replaced[2].Start = replaced[2].Start.Add(time.Hour)
	for _, c := range []struct {
		name       string
		lists      [][]platform.Proc
		notSshd    int
		want       string
		wantDanger string
	}{
		{"a session scope under pam_systemd", [][]platform.Proc{in(session)}, 0, scopeKill("session-5.scope") + sshdOnly, ""},
		{"a session scope of a login with no audit session ID", [][]platform.Proc{in("/user.slice/user-0.slice/session-c3.scope")}, 0, scopeKill("session-c3.scope") + sshdOnly, ""},
		{"sshd's own service, which a host without pam_systemd puts it in", [][]platform.Proc{in("/system.slice/ssh.service")}, 0, sshdOnly, ""},
		{"a container's session scope", [][]platform.Proc{in("/system.slice/docker-ab.scope/user.slice/user-1000.slice/session-1.scope")}, 0, sshdOnly, ""},
		{"a cgroup below a session scope", [][]platform.Proc{in(session + "/app.slice")}, 0, sshdOnly, ""},
		{"a second connection in the scope", [][]platform.Proc{shared}, 0, sshdOnly, "session-5.scope holds sshd process 200"},
		{"a listener that root started by hand in the scope", [][]platform.Proc{in(session, proc(300, 1, 0, listenerTitle, ""))}, 0, sshdOnly, "session-5.scope holds sshd process 300"},
		{"a process titled like sshd that does not run sshd's file", [][]platform.Proc{in(session, proc(300, 1, 0, "sshd: x", ""))}, 300, scopeKill("session-5.scope") + sshdOnly, ""},
		{"an account's own sshd, which any account can run", [][]platform.Proc{in(session, proc(300, 1, 1000, listenerTitle, ""))}, 0, scopeKill("session-5.scope") + sshdOnly, ""},
		{"a scope that the connection has left since the scan", [][]platform.Proc{in(session), in("/system.slice/ssh.service")}, 0, sshdOnly, ""},
		{"a privileged pid that is another process since the scan", [][]platform.Proc{in(session), replaced}, 0, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := &fakeProcs{lists: c.lists, files: files(lapsedAt(mark))}
			running := exes(c.lists[len(c.lists)-1])
			delete(running, c.notSshd)
			fake := &runnertest.Fake{Runs: running}
			logins := &fakeLogins{byPID: map[int]report.Acceptance{100: certLogin(lapsedAt(mark)), 200: keyLogin(13), 300: keyLogin(13)}}
			rep, err := sessions.Enforce(t.Context(), procs, logins, fake, revs{}, mark, 0)
			if err != nil {
				t.Fatalf("Enforce: %v", err)
			}
			if got := fake.Log(); got != c.want {
				t.Errorf("sent:\n%swant:\n%s", got, c.want)
			}
			if wantEnded := min(len(c.want), 1); rep.Ended != wantEnded {
				t.Errorf("Ended = %d, want %d", rep.Ended, wantEnded)
			}
			switch {
			case c.wantDanger == "" && len(rep.Dangers) != 0, c.wantDanger != "" && (len(rep.Dangers) != 1 || !strings.Contains(rep.Dangers[0], c.wantDanger)):
				t.Errorf("dangers = %q, want %q", rep.Dangers, c.wantDanger)
			}
		})
	}
}

func TestEnforceEndsTheOtherSessionsWhenOneFails(t *testing.T) {
	const authB, authC = "/tmp/sshauth.BBBBBBBBBBBBBBB", "/tmp/sshauth.CCCCCCCCCCCCCCC"
	list := host(connection(100, authA), connection(200, authB), inCgroup(connection(300, authC), "/user.slice/user-1000.slice/session-7.scope"))
	procs := &fakeProcs{
		lists:   [][]platform.Proc{list},
		files:   map[string]string{authA: authText(lapsedAt(mark)), authB: authText(lapsedAt(mark)), authC: authText(lapsedAt(mark))},
		readErr: map[string]error{authA: errors.New("input/output error")},
	}
	logins := &fakeLogins{byPID: map[int]report.Acceptance{100: certLogin(lapsedAt(mark)), 200: certLogin(lapsedAt(mark)), 300: certLogin(lapsedAt(mark))}}
	refused := errors.New("refused")
	denied := func(runner.Cmd) ([]byte, error) { return []byte("Access denied"), errors.New("exit status 1") }
	k := refusing{Fake: &runnertest.Fake{Runs: exes(list), Script: denied}, pid: 200, err: refused}
	rep, err := sessions.Enforce(t.Context(), procs, logins, k, revs{}, mark, 0)
	if !errors.Is(err, refused) {
		t.Errorf("Enforce error = %v, want the refusal", err)
	}
	if err == nil || !strings.Contains(err.Error(), "session-7.scope") || !strings.Contains(err.Error(), `"Access denied"`) {
		t.Errorf("Enforce error = %v, want the failed scope kill, named and with its output", err)
	}
	if got, want := k.Log(), "kill sshd 201 9\n"+scopeKill("session-7.scope")+"kill sshd 300 9\nkill sshd 301 9\n"; got != want {
		t.Errorf("signals:\n%swant:\n%s", got, want)
	}
	if rep.Ended != 2 || len(rep.Dangers) != 1 {
		t.Errorf("report = %+v, want 2 ended and 1 danger", rep)
	}
	if procs.calls != 2 {
		t.Errorf("processes were listed %d times, want 2", procs.calls)
	}
}

func TestEnforceCutsTheScopeKillsAtTheirSharedBound(t *testing.T) {
	sessions.SetScopeBound(t, 50*time.Millisecond)
	var groups [][]platform.Proc
	files, byPID := map[string]string{}, map[int]report.Acceptance{}
	for i, top := range []int{100, 200, 300} {
		auth := fmt.Sprintf("/tmp/sshauth.%015d", i)
		groups = append(groups, inCgroup(connection(top, auth), fmt.Sprintf("/user.slice/user-1000.slice/session-%d.scope", i+1)))
		files[auth], byPID[top] = authText(lapsedAt(mark)), certLogin(lapsedAt(mark))
	}
	list := host(groups...)
	hung := func(c runner.Cmd) ([]byte, error) {
		select {
		case <-c.Ctx.Done():
			return nil, c.Ctx.Err()
		case <-time.After(3 * time.Second):
			return nil, errors.New("the scope kill was never cut")
		}
	}
	fake := &runnertest.Fake{Runs: exes(list), Script: hung}
	start := time.Now()
	rep, err := sessions.Enforce(t.Context(), &fakeProcs{lists: [][]platform.Proc{list}, files: files}, &fakeLogins{byPID: byPID}, fake, revs{}, mark, 0)
	if took := time.Since(start); took > time.Second {
		t.Errorf("Enforce took %v, want the scope kills cut at the shared 50ms", took)
	}
	if err == nil || !strings.Contains(err.Error(), "2 scope kills were not run") {
		t.Errorf("Enforce error = %v, want the 2 scope kills after the first named as not run", err)
	}
	for _, pid := range []int{100, 101, 200, 201, 300, 301} {
		if want := fmt.Sprintf("kill sshd %d 9\n", pid); !strings.Contains(fake.Log(), want) {
			t.Errorf("signals:\n%sdo not hold %q", fake.Log(), want)
		}
	}
	if rep.Ended != 3 {
		t.Errorf("Ended = %d, want 3", rep.Ended)
	}
}

type refusing struct {
	*runnertest.Fake
	pid int
	err error
}

func (r refusing) Kill(name string, pid int, sig syscall.Signal) error {
	if pid == r.pid {
		return r.err
	}
	return r.Fake.Kill(name, pid, sig)
}

// TestEnforceAsksForTheLoginAndTheAuthFileOfTheConnectionsPrivilegedProcess asks about sshd's privileged process and
// not the account's shell, which can have mounted another /tmp over it.
func TestEnforceAsksForTheLoginAndTheAuthFileOfTheConnectionsPrivilegedProcess(t *testing.T) {
	procs := &fakeProcs{lists: [][]platform.Proc{host(connection(100, authA))}, files: files(valid())}
	logins := &fakeLogins{byPID: at(certLogin(valid()))}
	if _, err := sessions.Enforce(t.Context(), procs, logins, &runnertest.Fake{}, revs{}, mark, 0); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(procs.readPIDs, []int{100}) {
		t.Errorf("auth files read through pids %v, want [100]", procs.readPIDs)
	}
	if want := time.Unix(1_700_000_100, 0); len(logins.asked) != 1 || !logins.asked[100].Equal(want) {
		t.Errorf("logins asked for (pid and start) %v, want pid 100 started at %v", logins.asked, want)
	}
}

func TestEnforceSignalsNothingWhenProcessesCannotBeListed(t *testing.T) {
	broken := errors.New("proc is gone")
	for _, c := range []struct {
		name        string
		listErr     []error
		wantErr     bool
		wantDangers int
	}{
		{"a host that cannot list", []error{platform.ErrUnsupported}, false, 1},
		{"a list that fails", []error{broken}, true, 0},
		{"a second list that fails", []error{nil, broken}, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := &fakeProcs{lists: [][]platform.Proc{host(connection(100, authA))}, files: files(lapsedAt(mark)), listErr: c.listErr}
			fake := &runnertest.Fake{}
			rep, err := sessions.Enforce(t.Context(), procs, &fakeLogins{byPID: at(certLogin(lapsedAt(mark)))}, fake, revs{}, mark, 0)
			if (err != nil) != c.wantErr || len(rep.Dangers) != c.wantDangers || fake.Log() != "" {
				t.Errorf("Enforce = %+v, %v, signals %q; want an error %v and %d dangers and no signal", rep, err, fake.Log(), c.wantErr, c.wantDangers)
			}
		})
	}
}
