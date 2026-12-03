package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestCheckReportsEachStaticWarningAtItsLine(t *testing.T) {
	const (
		agent    = "agents:\n  a: {key: <k10>}\n"
		approval = "  - {who: a, as: ops, on: web1, approval: required, max: 30m}\n"
		owner    = "  - {who: owner, as: ops, on: web1}\n"
		use      = "grants:\n  - {who: a, as: r, on: web1}\n"
	)
	web1 := "hosts:\n  web1: {target: ops@web1.example.test}\n"
	role := func(r string) string { return "hosts:\n  web1: {}\n" + agent + "roles:\n  r: " + r + "\n" + use }
	const noAccount = `policy.yaml:2: warning: no grant of the owner gives the account "ops" on host "web1", so the owner's ssh login there is refused and Tilism Access can't push to it`
	tests := []struct {
		name string
		file string
		want []string
	}{
		{"an editor in a role", role(`{account: deploy, sudo: ["/usr/bin/vim"]}`),
			[]string{`policy.yaml:6: warning: the sudo command "/usr/bin/vim" as root in role "r" on host "web1" can open a shell and write any file (editor)`}},
		{"an interpreter that runs as another user", role(`{account: dba, sudo_as: {postgres: ["/usr/bin/psql"]}}`),
			[]string{`policy.yaml:6: warning: the sudo command "/usr/bin/psql" as "postgres" in role "r" on host "web1" can open a shell and run any code (interpreter)`}},
		{"a host's own version of a role", "hosts:\n  web1:\n    roles:\n      r: {account: deploy, sudo: [\"/usr/bin/less\"]}\nroles:\n  r: {account: deploy}\n" + agent + use,
			[]string{`policy.yaml:4: warning: the sudo command "/usr/bin/less" as root in role "r" on host "web1" can open a shell (pager)`}},
		{"a version suffix, a case-insensitive name and a name with a variant", role(`{account: deploy, sudo: ["/usr/bin/python3.11", "/usr/bin/VIM", "/usr/bin/vim.basic"]}`),
			[]string{
				`policy.yaml:6: warning: the sudo command "/usr/bin/VIM" as root in role "r" on host "web1" can open a shell and write any file (editor)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/python3.11" as root in role "r" on host "web1" can open a shell and run any code (interpreter)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/vim.basic" as root in role "r" on host "web1" can open a shell and write any file (editor)`}},
		{"systemd tools that print through a pager", role(`{account: deploy, sudo: ["/usr/bin/systemctl edit nginx", "/usr/bin/systemctl status nginx", "/usr/bin/journalctl -u nginx", "/usr/bin/systemctl"]}`),
			[]string{
				`policy.yaml:6: warning: the sudo command "/usr/bin/journalctl -u nginx" as root in role "r" on host "web1" can open a shell (pager)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/systemctl" as root in role "r" on host "web1" can open a shell (pager)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/systemctl edit nginx" as root in role "r" on host "web1" can open an editor, and so a shell, and change what a service runs (service-edit)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/systemctl status nginx" as root in role "r" on host "web1" can open a shell (pager)`}},
		{"a program that runs others, 1 that writes files and 1 that changes modes", role(`{account: deploy, sudo: ["/usr/bin/env", "/usr/bin/tee", "/usr/bin/chmod"]}`),
			[]string{
				`policy.yaml:6: warning: the sudo command "/usr/bin/chmod" as root in role "r" on host "web1" can change the mode or the owner of any file (file-mode)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/env" as root in role "r" on host "web1" can run any program, a shell included (runner)`,
				`policy.yaml:6: warning: the sudo command "/usr/bin/tee" as root in role "r" on host "web1" can write any file or run another program (tool)`}},
		{"commands that open no shell", role(`{account: deploy, sudo: ["/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u nginx --no-pager", "/usr/bin/id"]}`), nil},
		{"a flagged role that no grant or delegation gives a server", "hosts:\n  web1: {}\nroles:\n  r: {account: deploy, sudo: [\"/usr/bin/vim\"]}\n", nil},
		{"a global role that 2 servers have", "hosts:\n  web1: {}\n  web2: {}\n" + agent + "roles:\n  r: {account: deploy, sudo: [\"/usr/bin/vim\"]}\ngrants:\n  - {who: a, as: r, on: \"*\"}\n",
			[]string{`policy.yaml:7: warning: the sudo command "/usr/bin/vim" as root in role "r" on hosts "web1", "web2" can open a shell and write any file (editor)`}},

		{"a host whose target user has no grant", web1, []string{noAccount}},
		{"a host whose target user has a grant of the owner", web1 + "grants:\n" + owner, nil},
		{"a host whose target user has only an approval grant for an agent", web1 + agent + "grants:\n" + approval, []string{noAccount}},
		{"a host whose only grant of the owner is for another account and another host", web1 + "  web2: {}\ngrants:\n  - {who: owner, as: deploy, on: web1}\n  - {who: owner, as: ops, on: web2}\n", []string{noAccount}},
		{"a host with no target", "hosts:\n  web1: {}\n", nil},

		{"a routine grant of a role with sudo commands of its own", role(`{account: deploy, sudo: ["/usr/bin/id"]}`), nil},
		{"a routine grant of a role that runs as an account that reaches root", "hosts:\n  web1: {}\n" + agent + "roles:\n  r: {account: deploy, sudo_as: {svc: [\"/usr/bin/id\"]}}\n  s: {account: svc, sudo: [\"/usr/bin/id\"]}\n" + use,
			[]string{`policy.yaml:9: warning: agent "a" reaches root on host "web1" as "deploy", because role "r" runs commands as "svc", which reaches root`}},
		{"a routine grant of a role with no sudo on an account that another role gives sudo", "hosts:\n  web1: {}\n" + agent + "roles:\n  r: {account: deploy}\n  s: {account: deploy, sudo: [\"/usr/bin/id\"]}\n" + use,
			[]string{`policy.yaml:9: warning: agent "a" reaches root on host "web1" as "deploy", because role "s" has sudo`}},
		{"a routine grant on 2 servers of a role that reaches root on both", "hosts:\n  web1: {}\n  web2: {}\n" + agent + "roles:\n  r: {account: deploy}\n  s: {account: deploy, sudo: [\"/usr/bin/id\"]}\ngrants:\n  - {who: a, as: r, on: \"*\"}\n",
			[]string{`policy.yaml:10: warning: agent "a" reaches root on hosts "web1", "web2" as "deploy", because role "s" has sudo`}},
		{"an envelope grant with commands", "hosts:\n  web1: {}\n" + agent + "grants:\n  - {who: a, as: root, on: web1, envelope: true, ttl: 15m, commands: [\"/usr/bin/id\"]}\n", nil},
		{"a routine grant of a role with no sudo, and the owner's and approval grants of root", "hosts:\n  web1: {}\n" + agent + "roles:\n  r: {account: deploy}\ngrants:\n  - {who: a, as: r, on: web1}\n  - {who: owner, as: root, on: web1}\n  - {who: a, as: root, on: web1, approval: required, max: 30m}\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, f := range Check([]byte(keyed(t, tt.file)), headSources(t), nil, Dismissals{}) {
				if !f.Warning {
					t.Errorf("finding %v stops the check, and none of these rules may", f)
				}
				got = append(got, f.String())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func TestDismissalHidesOnlyTheCommandOfTheSameRoleRunAsAndServer(t *testing.T) {
	const file = "hosts:\n  web1: {}\n  web2: {}\n  web3:\n    roles:\n      r: {account: dba, sudo: [\"/usr/bin/psql\"]}\n" +
		"agents:\n  a: {key: <k10>}\nroles:\n  r: {account: dba, sudo: [\"/usr/bin/psql\"], sudo_as: {postgres: [\"/usr/bin/psql\"]}}\ngrants:\n  - {who: a, as: r, on: \"*\"}\n"
	const psql = "/usr/bin/psql"
	tests := []struct {
		name   string
		hidden []Escape
		want   [3]bool
		shown  string
	}{
		{"the global role as root on both servers", []Escape{{"web1", "r", "", psql}, {"web2", "r", "", psql}}, [3]bool{false, true, false}, ""},
		{"the global role as root on 1 of its 2 servers", []Escape{{"web1", "r", "", psql}}, [3]bool{}, `on host "web2" can`},
		{"the global role as postgres on both servers", []Escape{{"web1", "r", "postgres", psql}, {"web2", "r", "postgres", psql}}, [3]bool{false, false, true}, `on hosts "web1", "web2" can`},
		{"the server's own version", []Escape{{"web3", "r", "", psql}}, [3]bool{true, false, false}, `on hosts "web1", "web2" can`},
		{"another role", []Escape{{"web1", "other", "", psql}, {"web2", "other", "", psql}, {"web3", "other", "", psql}}, [3]bool{}, ""},
		{"another command", []Escape{{"web1", "r", "", "/usr/bin/mysql"}, {"web2", "r", "", "/usr/bin/mysql"}, {"web3", "r", "", "/usr/bin/mysql"}}, [3]bool{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hidden := Dismissals{}
			for _, e := range tt.hidden {
				hidden[e] = true
			}
			var got []bool
			var root string
			for _, f := range Check([]byte(keyed(t, file)), headSources(t), nil, hidden) {
				if strings.HasPrefix(f.Message, "the sudo command") {
					if len(got) == 1 {
						root = f.Message
					}
					got = append(got, f.Dismissed)
				}
			}
			if len(got) != 3 || [3]bool(got) != tt.want {
				t.Errorf("dismissed (web3's own version, root, postgres) = %v, want %v", got, tt.want)
			}
			if !strings.Contains(root, tt.shown) {
				t.Errorf("the global role as root says %q, want it to hold %q", root, tt.shown)
			}
		})
	}
}
