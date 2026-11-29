package bundle

import (
	"strings"
	"testing"
)

func windowPrev() Grants {
	g := baseGrants()
	editAccount(&g, "deploy", func(a *Account) {
		a.Bounded = NewList(a.Bounded.At(0), Line{CA: "routine", Principal: "deploy@s2", Command: "/usr/local/bin/status"})
	})
	g.RoutineSyncHours = 0
	return g
}

func onAccount(name string, f func(*Account)) func(*Grants) {
	return func(g *Grants) { editAccount(g, name, f) }
}

func onRole(name string, f func(*AccessRole)) func(*Grants) {
	return func(g *Grants) {
		r, _ := g.Roles.Get(name)
		f(&r)
		g.Roles = put(g.Roles, name, r)
	}
}

func onCI(f func(*Delegation)) func(*Grants) {
	return func(g *Grants) { editDelegation(g, "ci", f) }
}

func TestCompareForWindowArmsOnlyADocumentThatExtendsAndGains(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(next *Grants)
		want WindowChange
	}{
		{"only version, previous and confirm_by change and expires moves later", func(n *Grants) {
			n.Version, n.Previous, n.ConfirmBy, n.Expires = 3, "sha256:"+strings.Repeat("1", 64), 1_900_000_000, n.Expires+1
		}, WindowExtends},
		{"a delegation's expires moves later", onCI(func(d *Delegation) { d.Expires++ }), WindowExtends},
		{"an absent list is written empty", func(n *Grants) { n.RecoveryKeys = NewList[string]() }, WindowExtends},

		{"host_cert changes", func(n *Grants) { n.HostCert = "ssh-ed25519-cert-v01@openssh.com AAAA" }, WindowArms},
		{"host_cert_keep changes", func(n *Grants) { n.HostCertKeep = true }, WindowArms},
		{"admin_keys gains a key", func(n *Grants) { n.AdminKeys = NewList(testKey(1), testKey(2), testKey(20)) }, WindowArms},
		{"break_glass gains a key", func(n *Grants) { n.BreakGlass = NewList(testKey(10), testKey(20)) }, WindowArms},
		{"agents gains an agent", func(n *Grants) { n.Agents = put(n.Agents, "agent-n", Agent{Keys: NewList(testKey(20))}) }, WindowArms},
		{"an agent gains a key", func(n *Grants) { n.Agents = put(n.Agents, "agent-m", Agent{Keys: NewList(testKey(4), testKey(20))}) }, WindowArms},
		{"accounts gains an account", func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{RoutinePrincipals: NewList("web@s2")})
		}, WindowArms},
		{"an account gains an admin principal", onAccount("ops", func(a *Account) { a.AdminPrincipals = NewList("ops@s2", "ops2@s2") }), WindowArms},
		{"an account gains a routine principal", onAccount("logs", func(a *Account) { a.RoutinePrincipals = NewList("logs@s2", "audit@s2") }), WindowArms},
		{"an account gains a bounded line of another principal", onAccount("deploy", func(a *Account) {
			a.Bounded = NewList(a.Bounded.At(0), a.Bounded.At(1), Line{CA: "routine", Principal: "ship@s2"})
		}), WindowArms},
		{"an account's delegated gains a delegation", onAccount("logs", func(a *Account) {
			a.Delegated = ents(Entry[List[string]]{Name: "ci", Value: NewList("logs@s2")})
		}), WindowArms},
		{"an array of an account's delegated gains a principal", onAccount("deploy", func(a *Account) {
			a.Delegated = ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2", "deploy@s2")})
		}), WindowArms},
		{"roles gains a role", func(n *Grants) { n.Roles = put(n.Roles, "web", AccessRole{Account: "web"}) }, WindowArms},
		{"a role gains a sudo command", onRole("ops", func(r *AccessRole) {
			r.Sudo = NewList("/usr/bin/systemctl restart caddy", "/usr/bin/systemctl reload caddy")
		}), WindowArms},
		{"a role's sudo_as gains a run-as user", onRole("deploy", func(r *AccessRole) { r.SudoAs = put(r.SudoAs, "app", NewList("/usr/bin/true")) }), WindowArms},
		{"an array of a role's sudo_as gains a command", onRole("deploy", func(r *AccessRole) {
			r.SudoAs = put(r.SudoAs, "www", NewList("/usr/bin/nginx -s reload", "/usr/bin/nginx -t"))
		}), WindowArms},
		{"delegations gains a delegation", func(n *Grants) {
			n.Delegations = put(n.Delegations, "cd", Delegation{Keys: NewList(testKey(20)), Quorum: 1, Expires: 4_000_000_000,
				Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("cert")}})
		}, WindowArms},

		{"the document's expires moves earlier", func(n *Grants) { n.Expires-- }, WindowNarrows},
		{"a delegation's expires moves earlier", onCI(func(d *Delegation) { d.Expires-- }), WindowNarrows},
		{"an agent's key is swapped for another", func(n *Grants) { n.Agents = put(n.Agents, "agent-m", Agent{Keys: NewList(testKey(20))}) }, WindowNarrows},
		{"an account goes", func(n *Grants) {
			n.Accounts = ents(Entry[Account]{Name: "deploy", Value: mustAccount(n, "deploy")}, Entry[Account]{Name: "ops", Value: mustAccount(n, "ops")},
				Entry[Account]{Name: "root", Value: mustAccount(n, "root")})
		}, WindowNarrows},
		{"a delegation's quorum is raised", onCI(func(d *Delegation) { d.Quorum = 3 }), WindowNarrows},
		{"a bounded line's from changes", onAccount("deploy", func(a *Account) {
			l := a.Bounded.At(0)
			l.From = "198.51.100.0/24"
			a.Bounded = NewList(l, a.Bounded.At(1))
		}), WindowNarrows},
		{"a gained bounded line has the ca and principal of a kept line", onAccount("deploy", func(a *Account) {
			a.Bounded = NewList(a.Bounded.At(0), a.Bounded.At(1), Line{CA: "ci", Principal: "deploy@s2", Command: "/usr/local/bin/other"})
		}), WindowNarrows},
		{"the kept bounded lines change order", onAccount("deploy", func(a *Account) { a.Bounded = NewList(a.Bounded.At(1), a.Bounded.At(0)) }), WindowNarrows},
		{"a role gains a group", onRole("logs", func(r *AccessRole) { r.Groups = NewList("systemd-journal", "adm") }), WindowNarrows},
		{"a gained role has groups, which join an account that exists", func(n *Grants) {
			n.Roles = put(n.Roles, "sftp", AccessRole{Account: "logs", Groups: NewList("sftponly")})
		}, WindowNarrows},
		{"a field that rule 2 does not name changes", func(n *Grants) { n.AdminThreshold = 1 }, WindowNarrows},
	} {
		t.Run(row.name, func(t *testing.T) {
			prev, next := windowPrev(), windowPrev()
			row.edit(&next)
			if got := CompareForWindow(prev, next); got != row.want {
				t.Errorf("CompareForWindow = %v; want %v", got, row.want)
			}
		})
	}
}

func TestCompareForWindowReadsTheOrderOfOnlyTheBoundedLines(t *testing.T) {
	sameLogin := func(command string) Line { return Line{CA: "ci", Principal: "deploy@s2", Command: command} }
	a, b := sameLogin("/usr/local/bin/deploy"), sameLogin("/usr/local/bin/status")
	for _, row := range []struct {
		name       string
		prev, next func(*Grants)
		want       WindowChange
	}{
		{"a repeated kept bounded line moves another behind it",
			onAccount("deploy", func(x *Account) { x.Bounded = NewList(a, b) }),
			func(n *Grants) {
				editAccount(n, "deploy", func(x *Account) { x.Bounded = NewList(b, a, b) })
				n.HostCert = "ssh-ed25519-cert-v01@openssh.com AAAA"
			}, WindowNarrows},
		{"a list that rule 2 does not name changes order",
			func(g *Grants) { g.ReadKeys = NewList(testKey(3), testKey(4)) },
			func(g *Grants) { g.ReadKeys = NewList(testKey(4), testKey(3)) }, WindowNarrows},
		{"a granting list other than bounded changes order",
			func(g *Grants) { g.AdminKeys = NewList(g.AdminKeys.At(0), testKey(21)) },
			func(g *Grants) { g.AdminKeys = NewList(testKey(21), g.AdminKeys.At(0)) }, WindowExtends},
	} {
		t.Run(row.name, func(t *testing.T) {
			prev, next := windowPrev(), windowPrev()
			row.prev(&prev)
			row.prev(&next)
			row.next(&next)
			if got := CompareForWindow(prev, next); got != row.want {
				t.Errorf("CompareForWindow = %v; want %v", got, row.want)
			}
		})
	}
}
