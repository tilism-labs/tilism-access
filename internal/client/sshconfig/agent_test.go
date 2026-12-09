package sshconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const testAgent = "bot"

type agentFixture struct {
	*fixture
	roles    map[string]string
	approved []Login
	key      ssh.PublicKey
}

func newAgentFixture(t *testing.T) *agentFixture {
	t.Helper()
	return &agentFixture{
		fixture: newFixture(t),
		roles:   map[string]string{"deploy": "deployer", "backup": "backuper"},
		key:     newSigner(t).PublicKey(),
	}
}

func (a *agentFixture) host(name string, h policydoc.Host) { a.hosts[name] = h }

func (a *agentFixture) head() policydoc.Doc {
	a.t.Helper()
	d := a.fixture.head()
	pairs := make([]policydoc.Entry[policydoc.Role], 0, len(a.roles))
	for name, account := range a.roles {
		pairs = append(pairs, policydoc.Entry[policydoc.Role]{Name: name, Value: policydoc.Role{Account: account}})
	}
	roles, err := policydoc.NewEntries(pairs...)
	if err != nil {
		a.t.Fatal(err)
	}
	d.Roles = roles
	return d
}

func (a *agentFixture) input() AgentInput {
	return AgentInput{Dir: a.state, Exe: a.exe, Head: a.head(), Agent: testAgent, Key: a.key, Approved: a.approved}
}

func (a *agentFixture) write() ([]Skipped, error) {
	a.t.Helper()
	return WriteAgent(a.input())
}

func routine(role, on, command string, ttl uint64) policydoc.Grant {
	return policydoc.Grant{Who: testAgent, As: role, On: on, Command: command, TTL: ttl}
}

func approval(account, on string) policydoc.Grant {
	return policydoc.Grant{Who: testAgent, As: account, On: on, Approval: "required", Max: 3600}
}

func (a *agentFixture) dirFile(rel string) string { return a.read(filepath.Join(a.state, rel)) }

func (a *agentFixture) sshOf(name string) string {
	a.t.Helper()
	out, err := sshG(a.t, ConfigPath(a.state), name)
	if err != nil {
		a.t.Fatalf("ssh -G %s: %v\n%s", name, err, out)
	}
	return out
}

func webHeads(a *agentFixture) {
	a.host("web1", policydoc.Host{Target: "ops@web1.example.test", Names: policydoc.NewList("web"), Addrs: policydoc.NewList("10.0.0.5")})
	a.host("web2", policydoc.Host{Target: "ops@web2.example.test", Port: 2222})
	a.host("web3", policydoc.Host{Target: "ops@web3.example.test"})
	a.grants = []policydoc.Grant{routine("deploy", "*", "", 0)}
}

func TestTheAgentsKnownHostsHoldOnlyTheAdminKeysAsHostCAs(t *testing.T) {
	a := newAgentFixture(t)
	webHeads(a)
	a.admin = append(a.admin, policydoc.AdminKey{Key: edLine(t), Label: "phone", Kind: "software"})
	a.host("db1", policydoc.Host{Target: "ops@db1.example.test"})
	a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0), routine("deploy", "web2", "", 0), routine("deploy", "web3", "", 0)}
	if _, err := a.write(); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, patterns := range []string{"web1,web,10.0.0.5", "web2", "web3"} {
		for _, key := range a.admin {
			want = append(want, "@cert-authority "+patterns+" "+keyOf(key.Key))
		}
	}
	got := strings.Split(strings.TrimSuffix(a.knownHostsOf(), "\n"), "\n")
	if !slices.Equal(got, want) {
		t.Errorf("known_hosts holds\n%s\nwant exactly these %d lines\n%s", strings.Join(got, "\n"), len(want), strings.Join(want, "\n"))
	}
	for _, alias := range []string{"deploy.web1", "deploy.web2", "deploy.web3"} {
		out := a.sshOf(alias)
		for _, line := range []string{"stricthostkeychecking true", "globalknownhostsfile /dev/null", "userknownhostsfile " + filepath.Join(a.state, "ssh", "known_hosts")} {
			if !strings.Contains(out, "\n"+line+"\n") {
				t.Errorf("ssh -G %s printed\n%s\nwant it to hold %q", alias, out, line)
			}
		}
	}
}

func (a *agentFixture) knownHostsOf() string { return a.dirFile("ssh/known_hosts") }

func (a *agentFixture) loginsOf() string { return a.dirFile("ssh/logins") }

func TestAgentAliasesCoverEveryGrantShape(t *testing.T) {
	two := func(a *agentFixture) {
		a.host("web1", targetOf("ops@web1.example.test"))
		a.host("web2", targetOf("ops@web2.example.test"))
	}
	rows := []struct {
		name    string
		setup   func(a *agentFixture)
		want    []Alias
		skipped map[string]string
		count   int
	}{
		{
			name: "a routine grant on 1 host",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("deploy", "web2", "", 0)}
			},
			want: []Alias{{Name: "deploy.web2", Role: "deploy", Host: "web2", Account: "deployer", TTL: 3600}},
		},
		{
			name: "a routine grant on a tag",
			setup: func(a *agentFixture) {
				a.host("web1", policydoc.Host{Target: "ops@web1.example.test", Tags: policydoc.NewList("web")})
				a.host("web2", policydoc.Host{Target: "ops@web2.example.test"})
				a.host("web3", policydoc.Host{Target: "ops@web3.example.test", Tags: policydoc.NewList("web")})
				a.grants = []policydoc.Grant{routine("deploy", "tag:web", "", 0)}
			},
			want: []Alias{
				{Name: "deploy.web1", Role: "deploy", Host: "web1", Account: "deployer", TTL: 3600},
				{Name: "deploy.web3", Role: "deploy", Host: "web3", Account: "deployer", TTL: 3600},
			},
		},
		{
			name:  "a routine grant on every host",
			setup: func(a *agentFixture) { two(a); a.grants = []policydoc.Grant{routine("deploy", "*", "", 600)} },
			want: []Alias{
				{Name: "deploy.web1", Role: "deploy", Host: "web1", Account: "deployer", TTL: 600},
				{Name: "deploy.web2", Role: "deploy", Host: "web2", Account: "deployer", TTL: 600},
			},
		},
		{
			name: "a host's own version of the role, with the same account",
			setup: func(a *agentFixture) {
				own, err := policydoc.NewEntries(policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deployer", Groups: policydoc.NewList("www")}})
				if err != nil {
					t.Fatal(err)
				}
				a.host("web1", policydoc.Host{Target: "ops@web1.example.test", Roles: own})
				a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0)}
			},
			want: []Alias{{Name: "deploy.web1", Role: "deploy", Host: "web1", Account: "deployer", TTL: 3600}},
		},
		{
			name: "a grant with a command",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("backup", "web1", "/usr/bin/backup", 900)}
			},
			want: []Alias{{Name: "backup.web1", Role: "backup", Host: "web1", Account: "backuper", Command: "/usr/bin/backup", TTL: 900}},
		},
		{
			name: "2 grants of 1 role on 1 host with the same command give 1 alias for the longest",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("deploy", "web1", "", 600), routine("deploy", "*", "", 1800)}
			},
			want: []Alias{
				{Name: "deploy.web1", Role: "deploy", Host: "web1", Account: "deployer", TTL: 1800},
				{Name: "deploy.web2", Role: "deploy", Host: "web2", Account: "deployer", TTL: 1800},
			},
		},
		{
			name: "2 grants of 1 role on 1 host with different commands",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("deploy", "web1", "/usr/bin/a", 0), routine("deploy", "web1", "/usr/bin/b", 0)}
			},
			skipped: map[string]string{"deploy.web1": "2 grants give deploy on web1 with different commands"},
		},
		{
			name: "an approval grant of the role's account hides the routine login",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("deploy", "*", "", 0), approval("deployer", "web1")}
			},
			want: []Alias{{Name: "deploy.web2", Role: "deploy", Host: "web2", Account: "deployer", TTL: 3600}},
		},
		{
			name: "an approval grant of the role's account hides a login whose routine grants also clash",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{routine("deploy", "web1", "/usr/bin/a", 0), routine("deploy", "web1", "/usr/bin/b", 0), approval("deployer", "web1")}
			},
		},
		{
			name: "an envelope grant gives no alias",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{{Who: testAgent, As: "root", On: "web1", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/reboot")}}
			},
			skipped: map[string]string{"root.web1": "root on demand is v0.2"},
		},
		{
			name: "the owner's grants and another agent's give none",
			setup: func(a *agentFixture) {
				two(a)
				a.grants = []policydoc.Grant{ownerGrant("deployer", "*"), {Who: "other", As: "deploy", On: "*"}}
			},
		},
		{
			name: "an alias that is the name of a host of the policy",
			setup: func(a *agentFixture) {
				a.host("web1", targetOf("ops@web1.example.test"))
				a.host("deploy.web1", targetOf("ops@other.example.test"))
				a.host("db1", policydoc.Host{Target: "ops@db1.example.test", Names: policydoc.NewList("deploy.db1")})
				a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0), routine("deploy", "db1", "", 0)}
			},
			skipped: map[string]string{"deploy.web1": "a name of the host deploy.web1", "deploy.db1": "a name of the host db1"},
		},
		{
			name: "a role whose alias is no host name that ensure takes",
			setup: func(a *agentFixture) {
				a.roles["db_admin"] = "dba"
				two(a)
				a.grants = []policydoc.Grant{routine("db_admin", "web1", "", 0)}
			},
			skipped: map[string]string{"db_admin.web1": "not a host name that ensure takes"},
		},
		{
			name: "a host with no target gives each of its aliases no block",
			setup: func(a *agentFixture) {
				a.host("web1", policydoc.Host{})
				a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0), routine("backup", "web1", "", 0)}
			},
			skipped: map[string]string{"deploy.web1": "no target in the policy", "backup.web1": "no target in the policy"},
		},
		{
			name: "a target that is not user@host",
			setup: func(a *agentFixture) {
				a.host("web1", targetOf("ops@web1.example.test:2222"))
				a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0)}
			},
			skipped: map[string]string{"deploy.web1": "web1.example.test:2222"},
		},
		{
			name: "4,097 aliases are 4,096 and the first over the cap is skipped",
			setup: func(a *agentFixture) {
				for h := range 65 {
					a.host(fmt.Sprintf("h%02d", h), targetOf(fmt.Sprintf("ops@h%02d.example.test", h)))
				}
				for r := range 64 {
					role := fmt.Sprintf("r%02d", r)
					a.roles[role] = "acct" + role
					a.grants = append(a.grants, routine(role, "*", "", 0))
				}
			},
			count:   4096,
			skipped: map[string]string{"r00.h64": "over the cap of 4096"},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			a := newAgentFixture(t)
			tc.setup(a)
			got, skipped := AgentAliases(a.head(), testAgent)
			if tc.count != 0 {
				if len(got) != tc.count {
					t.Errorf("AgentAliases gave %d aliases, want %d", len(got), tc.count)
				}
			} else if !slices.Equal(got, tc.want) {
				t.Errorf("AgentAliases = %+v, want %+v", got, tc.want)
			}
			reasons := map[string]string{}
			for _, s := range skipped {
				reasons[s.Name] = s.Reason
			}
			if len(reasons) != len(skipped) || len(reasons) != len(tc.skipped) {
				t.Errorf("the result leaves out %v, want %d entries, named %v", skipped, len(tc.skipped), tc.skipped)
			}
			for name, part := range tc.skipped {
				if !strings.Contains(reasons[name], part) {
					t.Errorf("the reason for %s is %q, want it to hold %q", name, reasons[name], part)
				}
			}
		})
	}
}

// assertNothingUnderExec fails when a Match line that runs a command is followed by anything but a Host or a Match line, because
// ssh skips every option under a Match whose command fails, and `ensure` may fail.
func assertNothingUnderExec(t *testing.T, config string) {
	t.Helper()
	lines := strings.Split(config, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "Match ") && strings.Contains(line, " exec ") && (i+1 == len(lines) || !strings.HasPrefix(lines[i+1], "Host ") && !strings.HasPrefix(lines[i+1], "Match ")) {
			t.Errorf("the line under %q is not a Host or a Match line:\n%s", line, config)
		}
	}
}

func approvedFixture(t *testing.T) *agentFixture {
	t.Helper()
	a := newAgentFixture(t)
	webHeads(a)
	a.roles["ops"] = "opsuser"
	a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0), approval("ops", "web1")}
	a.approved = []Login{{Account: "ops", Host: "web1"}}
	return a
}

// TestTheAgentConfigIsAFixedStubThatKeepsOutANameWithASingleQuote asserts the single-quote exclusion on the text, because OpenSSH
// 9.6 and later refuse such a name before any Match runs, so real ssh can't show it.
func TestTheAgentConfigIsAFixedStubThatKeepsOutANameWithASingleQuote(t *testing.T) {
	rows := []struct {
		name string
		make func(t *testing.T) *agentFixture
	}{
		{"a head with no host", newAgentFixture},
		{"a head with routine grants and an approval", approvedFixture},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.make(t)
			if _, err := a.write(); err != nil {
				t.Fatal(err)
			}
			want := configHeader +
				`Match originalhost "*,!*'*" exec "'` + a.exe + `' --agent-dir '` + a.state + `' ensure '%n'"` + "\n" +
				"Match all\n" +
				"Include " + filepath.Join(a.state, "ssh", "logins") + "\n"
			if got := a.dirFile("ssh/config"); got != want {
				t.Errorf("the config is\n%s\nwant the stub\n%s", got, want)
			}
		})
	}
}

func TestTheAgentConfigRunsNothingForANameWithShellSyntax(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh is not installed")
	}
	rows := []struct {
		name string
		runs bool
	}{
		{"deploy.web1", true},
		{"a'b", false},
		{"a$(id)b", false},
		{"a`id`b", false},
		{"a;id", false},
		{"a\nb", false},
	}
	for i, tc := range rows {
		// The subtest is named by its number, because t.TempDir puts a name into a path, and a path with these bytes is refused.
		t.Run(fmt.Sprintf("name %d", i), func(t *testing.T) {
			a := approvedFixture(t)
			marker := filepath.Join(filepath.Dir(a.state), "ensure-ran")
			a.exe = script(t, a.exe, `echo "$@" >> "`+marker+`"`)
			if _, err := a.write(); err != nil {
				t.Fatal(err)
			}
			out, _ := sshG(t, ConfigPath(a.state), tc.name)
			_, err := os.Stat(marker)
			if ran := err == nil; ran != tc.runs {
				t.Errorf("ssh -G %q ran ensure = %v, want %v", tc.name, ran, tc.runs)
			}
			if resolved := strings.Contains(out, "\nhostkeyalias "); resolved != tc.runs {
				t.Errorf("ssh -G %q printed\n%s\nwant a block of the head = %v", tc.name, out, tc.runs)
			}
		})
	}
}

func TestTheAgentConfigPutsNothingUnderAMatchExec(t *testing.T) {
	a := approvedFixture(t)
	marker := filepath.Join(filepath.Dir(a.state), "ensure-ran")
	a.exe = script(t, a.exe, `echo ran >> "`+marker+`"; exit 7`)
	if _, err := a.write(); err != nil {
		t.Fatal(err)
	}
	assertNothingUnderExec(t, a.dirFile("ssh/config"))
	for name, cert := range map[string]string{"deploy.web1": "routine/deploy.web1-cert.pub", "ops@web1": "approved/ops@web1-cert.pub"} {
		out := a.sshOf(name)
		for _, want := range []string{"\nhostkeyalias web1\n", "\ncertificatefile " + filepath.Join(a.state, cert) + "\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("ssh -G %s printed\n%s\nwant it to hold %q after an ensure that failed", name, out, want)
			}
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("ssh did not run ensure, so the test did not see it fail: %v", err)
	}
}

func TestTheAgentConfigNamesOnlyThePublicHalfAndTheHolder(t *testing.T) {
	a := approvedFixture(t)
	if _, err := a.write(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"ssh/config", "ssh/logins"} {
		if text := a.dirFile(file); strings.Contains(text, "ProxyJump") || strings.Contains(text, ".sealed") {
			t.Errorf("%s names a jump or a sealed key:\n%s", file, text)
		}
	}
	if want := keyOf(string(ssh.MarshalAuthorizedKey(a.key))) + "\n"; a.dirFile("ssh/id.pub") != want {
		t.Errorf("ssh/id.pub is %q, want the 1 key line %q", a.dirFile("ssh/id.pub"), want)
	}
	cfg := filepath.Join(filepath.Dir(a.state), "forwarding")
	a.put(cfg, "Include "+ConfigPath(a.state)+"\nHost *\n    ForwardAgent yes\n    IdentityAgent SSH_AUTH_SOCK\n")
	for _, name := range []string{"deploy.web1", "ops@web1"} {
		out, err := sshG(t, cfg, name)
		if err != nil {
			t.Fatalf("ssh -G %s: %v\n%s", name, err, out)
		}
		for _, want := range []string{
			"\nidentityfile " + a.state + "/ssh/id.pub\n", "\nidentityagent " + a.state + "/run/login.sock\n", "\nforwardagent no\n",
			"\nidentitiesonly yes\n", "\nuserknownhostsfile " + a.state + "/ssh/known_hosts\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("ssh -G %s printed\n%s\nwant it to hold %q", name, out, want)
			}
		}
		if strings.Contains(out, "proxyjump") {
			t.Errorf("ssh -G %s printed a jump:\n%s", name, out)
		}
	}
}

func TestAnApprovedLoginUsesItsCertificateOnlyForItsAccount(t *testing.T) {
	a := approvedFixture(t)
	if _, err := a.write(); err != nil {
		t.Fatal(err)
	}
	approved := filepath.Join(a.state, "approved", "ops@web1-cert.pub")
	out := a.sshOf("ops@web1")
	for _, want := range []string{"\ncertificatefile " + approved + "\n", "\nhostkeyalias web1\n", "\nhostname web1.example.test\n", "\nuser ops\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("ssh -G ops@web1 printed\n%s\nwant it to hold %q", out, want)
		}
	}
	if out := a.sshOf("other@web1"); strings.Contains(out, "approved") || strings.Contains(out, "hostkeyalias") {
		t.Errorf("ssh -G other@web1 printed\n%s\nwant no option of the approved login for another account", out)
	}
	if out := a.sshOf("deploy.web1"); strings.Contains(out, "approved") || !strings.Contains(out, "\nuser deployer\n") {
		t.Errorf("ssh -G deploy.web1 printed\n%s\nwant the routine login as deployer with no approved certificate", out)
	}
}

func fillTheConfig(a *agentFixture) {
	for h := range 65 {
		a.host(fmt.Sprintf("h%02d", h), targetOf(fmt.Sprintf("ops@h%02d.example.test", h)))
	}
	a.grants = []policydoc.Grant{approval("ops", "web1")}
	for r := range 64 {
		role := fmt.Sprintf("r%02d", r)
		a.roles[role] = "acct" + role
		a.grants = append(a.grants, routine(role, "*", "", 0))
	}
}

func TestAnApprovedLoginThatTheHeadDoesNotGrantHasNoBlock(t *testing.T) {
	rows := []struct {
		name   string
		setup  func(a *agentFixture)
		login  Login
		skip   string
		reason string
	}{
		{"the host is gone", func(a *agentFixture) {}, Login{Account: "ops", Host: "web9"}, "ops@web9", "the policy has no host web9"},
		{"the approval grant is gone", func(a *agentFixture) { a.grants = a.grants[:1] }, Login{Account: "ops", Host: "web1"}, "ops@web1", "no approval grant"},
		{"the account is only a routine one", func(a *agentFixture) {}, Login{Account: "deployer", Host: "web1"}, "deployer@web1", "no approval grant"},
		{"the account is not an account", func(a *agentFixture) {}, Login{Account: "../ops", Host: "web1"}, `"../ops@web1"`, "not an account and a host"},
		{"the host has no target", func(a *agentFixture) { a.host("web1", policydoc.Host{}) }, Login{Account: "ops", Host: "web1"}, "ops@web1", "no target in the policy"},
		{"the cap is full", fillTheConfig, Login{Account: "ops", Host: "web1"}, "ops@web1", "over the cap"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			a := approvedFixture(t)
			tc.setup(a)
			a.approved = []Login{tc.login}
			skipped, err := a.write()
			if err != nil {
				t.Fatal(err)
			}
			reasons := map[string]string{}
			for _, s := range skipped {
				reasons[s.Name] = s.Reason
			}
			if !strings.Contains(reasons[tc.skip], tc.reason) {
				t.Errorf("the reason for %s is %q in %v, want it to hold %q", tc.skip, reasons[tc.skip], skipped, tc.reason)
			}
			if strings.Contains(a.loginsOf(), " user "+tc.login.Account) {
				t.Errorf("the logins have a block for the login:\n%s", a.loginsOf())
			}
		})
	}
}

func TestAnApprovedLoginWithBytesThatSSHReadsAsSyntaxHasNoBlock(t *testing.T) {
	var logins []Login
	for _, bad := range []string{" ", "\n", `"`, "%", "$"} {
		logins = append(logins, Login{Account: "ops" + bad + "x", Host: "web1"}, Login{Account: "ops", Host: "web" + bad + "1"})
	}
	logins = append(logins, Login{Account: "-ops", Host: "web1"}, Login{Account: "ops", Host: "-web1"})
	for i, login := range logins {
		// The subtest is named by its number, because t.TempDir puts a name into a path, and a path with these bytes is refused.
		t.Run(fmt.Sprintf("login %d", i), func(t *testing.T) {
			a := approvedFixture(t)
			a.approved = nil
			if _, err := a.write(); err != nil {
				t.Fatal(err)
			}
			want := a.loginsOf()
			a.approved = []Login{login}
			skipped, err := a.write()
			if err != nil {
				t.Fatal(err)
			}
			if len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "not an account and a host") {
				t.Errorf("the result for %q is %v, want 1 login left out as not an account and a host", login, skipped)
			}
			if got := a.loginsOf(); got != want {
				t.Errorf("the logins are\n%s\nwant the ones of a write with no approved login", got)
			}
		})
	}
}

func TestAnApprovedLoginThatIsListedTwiceIsWrittenOnce(t *testing.T) {
	a := approvedFixture(t)
	a.approved = []Login{{Account: "ops", Host: "web1"}, {Account: "ops", Host: "web1"}}
	skipped, err := a.write()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(a.loginsOf(), " user ops\n"); n != 1 {
		t.Errorf("the logins have %d blocks of the login, want 1", n)
	}
	if len(skipped) != 1 || skipped[0].Name != "ops@web1" || !strings.Contains(skipped[0].Reason, "listed twice") {
		t.Errorf("the result is %v, want the repeat as listed twice", skipped)
	}
}

func TestTheLoginsThatAWriteLeavesOutAreCapped(t *testing.T) {
	a := newAgentFixture(t)
	for h := range maxSkipped + 36 {
		a.host(fmt.Sprintf("h%03d", h), policydoc.Host{})
	}
	a.grants = []policydoc.Grant{routine("deploy", "*", "", 0)}
	_, skipped := AgentAliases(a.head(), testAgent)
	if len(skipped) != maxSkipped+1 {
		t.Fatalf("%d logins are left out, want %d named and 1 entry for the rest", len(skipped), maxSkipped)
	}
	if last := skipped[len(skipped)-1]; !strings.Contains(last.Reason, "36 more") {
		t.Errorf("the last entry is %+v, want it to count 36 more", last)
	}
}

func TestAnApprovedLoginThatHasNoBlockIsNamedAfterTheCapIsFull(t *testing.T) {
	fullList := func(a *agentFixture) {
		for h := range maxSkipped + 36 {
			a.host(fmt.Sprintf("h%03d", h), policydoc.Host{})
		}
		a.grants = []policydoc.Grant{routine("deploy", "*", "", 0), approval("ops", "web1")}
	}
	rows := []struct {
		name   string
		setup  func(a *agentFixture)
		logins []Login
		more   bool
	}{
		{"the named list is full", fullList, []Login{{Account: "ops", Host: "web9"}, {Account: "deployer", Host: "web1"}}, true},
		{"the named list is full and a login is listed twice", fullList, []Login{{Account: "ops", Host: "web1"}, {Account: "ops", Host: "web1"}}, true},
		{"the config is full", fillTheConfig, []Login{{Account: "ops", Host: "web1"}, {Account: "ops", Host: "web2"}}, false},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			a := approvedFixture(t)
			tc.setup(a)
			a.approved = tc.logins
			skipped, err := a.write()
			if err != nil {
				t.Fatal(err)
			}
			named := map[string]bool{}
			for _, s := range skipped {
				named[s.Name] = true
			}
			for _, l := range tc.logins {
				if !named[l.Name()] {
					t.Errorf("the result does not name %s, which has no block: %v", l.Name(), skipped)
				}
			}
			if tc.more && !named["more logins"] {
				t.Errorf("the result is %v, want it to count the logins that it does not name, or the row proves nothing about the cap", skipped)
			}
		})
	}
}

func TestAFailedAgentConfigWriteKeepsKnownHostsFirst(t *testing.T) {
	a := newAgentFixture(t)
	webHeads(a)
	a.put(filepath.Join(a.state, "ssh", "known_hosts"), "old\n")
	a.put(filepath.Join(AgentLoginsPath(a.state), "occupied"), "x")
	if skipped, err := a.write(); err == nil {
		t.Fatalf("WriteAgent = %v, nil; want an error for a logins path that is a directory", skipped)
	}
	if got := a.knownHostsOf(); !strings.HasPrefix(got, "@cert-authority web1,web,10.0.0.5 ") {
		t.Errorf("known_hosts is %q, want the new one", got)
	}
}

func TestWriteAgentRefusesAPathSSHWouldExpand(t *testing.T) {
	t.Run("a directory with a percent sign", func(t *testing.T) {
		a := approvedFixture(t)
		a.state += "%"
		if _, err := a.write(); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("WriteAgent = %v, want %v", err, ErrUnsafePath)
		}
		if _, err := os.Lstat(a.state); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the directory exists after a refused path: %v", err)
		}
	})
	t.Run("a binary with a quote", func(t *testing.T) {
		a := approvedFixture(t)
		a.exe = filepath.Join(filepath.Dir(a.exe), "it's")
		if _, err := a.write(); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("WriteAgent = %v, want %v", err, ErrUnsafePath)
		}
		if _, err := os.Lstat(a.state); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the directory exists after a refused binary: %v", err)
		}
	})
}

func TestWriteAgentRefusesWhatIsNotAnAgentOrItsKey(t *testing.T) {
	for name, edit := range map[string]func(in *AgentInput){
		"an empty name":     func(in *AgentInput) { in.Agent = "" },
		"a name with a dot": func(in *AgentInput) { in.Agent = "a.b" },
		"the owner's name":  func(in *AgentInput) { in.Agent = policydoc.OwnerWho },
		"the owner's login": func(in *AgentInput) { in.Agent = policydoc.OwnerLoginKeyID },
		"no key":            func(in *AgentInput) { in.Key = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a := approvedFixture(t)
			in := a.input()
			edit(&in)
			if _, err := WriteAgent(in); err == nil {
				t.Fatal("WriteAgent wrote a config")
			}
			if _, err := os.Lstat(a.state); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the directory exists after a refused input: %v", err)
			}
		})
	}
}

func TestAgentSSHTrustsOnlyAHostCertificateOfAnAdminKey(t *testing.T) {
	rows := []struct {
		name           string
		presented      func(t *testing.T, plain, rotated, admin, outsider ssh.Signer) ssh.Signer
		connects       bool
		revokesRotated bool
	}{
		{"a certificate of an admin key for the host", func(t *testing.T, _, rotated, admin, _ ssh.Signer) ssh.Signer {
			return hostCert(t, admin, rotated, "web1")
		}, true, false},
		{"a certificate of an admin key for a host key that the head revokes", func(t *testing.T, _, rotated, admin, _ ssh.Signer) ssh.Signer {
			return hostCert(t, admin, rotated, "web1")
		}, false, true},
		{"the host's plain key", func(_ *testing.T, plain, _, _, _ ssh.Signer) ssh.Signer { return plain }, false, false},
		{"a certificate of a key that is not in the head", func(t *testing.T, _, rotated, _, outsider ssh.Signer) ssh.Signer {
			return hostCert(t, outsider, rotated, "web1")
		}, false, false},
		{"a certificate of an admin key for another host", func(t *testing.T, _, rotated, admin, _ ssh.Signer) ssh.Signer {
			return hostCert(t, admin, rotated, "web2")
		}, false, false},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			plain, rotated, admin, outsider := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
			server := newExecServer(t, tc.presented(t, plain, rotated, admin, outsider))
			a := newAgentFixture(t)
			a.admin = []policydoc.AdminKey{{Key: lineOf(t, admin.PublicKey()), Label: "laptop", Kind: "software"}}
			if tc.revokesRotated {
				a.revoked = []string{lineOf(t, rotated.PublicKey())}
			}
			a.host("web1", policydoc.Host{Target: "ops@127.0.0.1", Port: uint64(server.port)}) //nolint:gosec // G115: a port is not negative
			a.grants = []policydoc.Grant{routine("deploy", "web1", "", 0)}
			if _, err := a.write(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*sessionLimit)
			defer cancel()
			cmd := exec.CommandContext(ctx, "ssh", "-F", ConfigPath(a.state), "-o", "BatchMode=yes", "deploy.web1", "true") //nolint:gosec // G204: the test's own ssh line, on files in its temporary directory
			cmd.Env = []string{"HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if connected := err == nil && server.commands() == 1; connected != tc.connects {
				t.Errorf("ssh connected = %v (err %v, %d commands run), want %v. It printed\n%s", connected, err, server.commands(), tc.connects, out)
			}
			// A refusal must be ssh's refusal of the host key. Any other failure, such as a missing binary or a config error,
			// would also connect to nothing and must not pass as the trust rule working.
			if !tc.connects && !strings.Contains(string(out), "Host key verification failed") {
				t.Errorf("ssh did not refuse the host key. It printed\n%s", out)
			}
		})
	}
}

func TestTheAgentConfigHasAPortOnlyWhenItIsNot22(t *testing.T) {
	a := newAgentFixture(t)
	webHeads(a)
	a.host("web3", policydoc.Host{Target: "ops@web3.example.test", Port: 22})
	if _, err := a.write(); err != nil {
		t.Fatal(err)
	}
	for alias, port := range map[string]int{"deploy.web1": 22, "deploy.web2": 2222, "deploy.web3": 22} {
		if out := a.sshOf(alias); !strings.Contains(out, "\nport "+strconv.Itoa(port)+"\n") {
			t.Errorf("ssh -G %s printed\n%s\nwant the port %d", alias, out, port)
		}
	}
	if logins := a.loginsOf(); strings.Count(logins, "    Port ") != 1 {
		t.Errorf("the logins write a Port line for a host on 22:\n%s", logins)
	}
}
