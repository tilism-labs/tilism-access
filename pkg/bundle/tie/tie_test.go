package tie

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	tieDeployCmd = "/usr/bin/id"
	tieUptime    = "/usr/bin/uptime"
)

func entriesOf[V any](t testing.TB, pairs ...canon.Entry[V]) canon.Entries[V] {
	t.Helper()
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func put[V any](t testing.TB, e canon.Entries[V], name string, v V) canon.Entries[V] {
	t.Helper()
	var pairs []canon.Entry[V]
	for p := range e.All() {
		if p.Name != name {
			pairs = append(pairs, p)
		}
	}
	return entriesOf(t, append(pairs, canon.Entry[V]{Name: name, Value: v})...)
}

func tieRulesPolicy(t *testing.T) policydoc.Doc {
	t.Helper()
	d := tiePolicy(t)
	s1Role := policydoc.Role{Account: "ops", Groups: canon.NewList("staff", "ops"), Sudo: canon.NewList(tieUptime),
		SudoAs: entriesOf(t, canon.Entry[canon.List[string]]{Name: "postgres", Value: canon.NewList("/usr/bin/psql")})}
	d.Hosts = entriesOf(t,
		canon.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{
			Target: "alice@s1.example", RootAccount: "rescue", Tags: canon.NewList("web"),
			Roles: entriesOf(t, canon.Entry[policydoc.Role]{Name: "ops", Value: s1Role})}},
		canon.Entry[policydoc.Host]{Name: "s2"})
	d.Roles = entriesOf(t,
		canon.Entry[policydoc.Role]{Name: "ops", Value: policydoc.Role{Account: "ops", Groups: canon.NewList("adm", "www-data"),
			Sudo:   canon.NewList(tieUptime, "/usr/bin/df"),
			SudoAs: entriesOf(t, canon.Entry[canon.List[string]]{Name: "postgres", Value: canon.NewList("/usr/bin/psql", "/usr/bin/pg_dump")})}},
		canon.Entry[policydoc.Role]{Name: "viewer", Value: policydoc.Role{Account: "viewer"}})
	d.Agents = entriesOf(t,
		canon.Entry[policydoc.Agent]{Name: "ci", Value: policydoc.Agent{Key: keyLine(t, 10)}},
		canon.Entry[policydoc.Agent]{Name: "mallory", Value: policydoc.Agent{Key: keyLine(t, 11)}})
	scope := func(hosts string, accounts ...string) policydoc.Scope {
		return policydoc.Scope{Hosts: canon.NewList(hosts), Kinds: canon.NewList("cert"), Accounts: canon.NewList(accounts...)}
	}
	deploy := scope("tag:web", "deploy", "web")
	deploy.Commands = canon.NewList(tieDeployCmd, tieUptime)
	d.Delegations = entriesOf(t,
		canon.Entry[policydoc.Delegation]{Name: "deploy", Value: policydoc.Delegation{Keys: canon.NewList(keyLine(t, 12), keyLine(t, 13)), Quorum: 1, Expires: 1_900_000_000, Scope: deploy}},
		canon.Entry[policydoc.Delegation]{Name: "free", Value: policydoc.Delegation{Keys: canon.NewList(keyLine(t, 14)), Quorum: 1, Expires: 1_900_000_000, Scope: scope("s1", "free")}},
		canon.Entry[policydoc.Delegation]{Name: "other", Value: policydoc.Delegation{Keys: canon.NewList(keyLine(t, 15)), Quorum: 1, Expires: 1_900_000_000, Scope: scope("s2", "deploy", names.RootAccount)}})
	return d
}

func tieRulesGrants(t *testing.T) bundle.Grants {
	t.Helper()
	g := tieGrants(t)
	g.Version = 1
	g.RootAccount, g.BreakGlassAccount = "rescue", "alice"
	deleg := func(expires int64, accounts []string, keys ...string) bundle.Delegation {
		return bundle.Delegation{Keys: canon.NewList(keys...), Quorum: 1, Expires: expires,
			Scope: bundle.DelegationScope{Hosts: canon.NewList("s1"), Kinds: canon.NewList("cert"), Accounts: canon.NewList(accounts...)}}
	}
	g.Delegations = entriesOf(t,
		canon.Entry[bundle.Delegation]{Name: "deploy", Value: deleg(1_900_000_000, []string{"web", "deploy"}, keyLine(t, 13), keyLine(t, 12))},
		canon.Entry[bundle.Delegation]{Name: "free", Value: deleg(1_900_000_000, []string{"free"}, keyLine(t, 14))})
	g.Roles = entriesOf(t, canon.Entry[bundle.AccessRole]{Name: "ops", Value: bundle.AccessRole{Account: "ops", Groups: canon.NewList("ops", "staff"), Sudo: canon.NewList(tieUptime),
		SudoAs: entriesOf(t, canon.Entry[canon.List[string]]{Name: "postgres", Value: canon.NewList("/usr/bin/psql")})}})
	g.Agents = entriesOf(t, canon.Entry[bundle.Agent]{Name: "ci", Value: bundle.Agent{Keys: canon.NewList(keyLine(t, 10))}})
	g.Accounts = entriesOf(t,
		canon.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{Bounded: canon.NewList(
			bundle.Line{CA: "deploy", Principal: "deploy@s1", Command: tieUptime}, bundle.Line{CA: "deploy", Principal: "deploy@s1", Command: tieDeployCmd})}},
		canon.Entry[bundle.Account]{Name: "free", Value: bundle.Account{Bounded: canon.NewList(bundle.Line{CA: "free", Principal: "free@s1", Command: "/usr/bin/anything"})}},
		canon.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{RoutinePrincipals: canon.NewList("ops@s1")}})
	return g
}

func tiedErr(t *testing.T, doc policydoc.Doc, g bundle.Grants, skipFormat bool) error {
	t.Helper()
	if !skipFormat {
		draft, _, err := bundle.NewGrantsDraft(g)
		if err != nil {
			t.Fatalf("the document is not one that the format accepts, so only the format would refuse it: %v", err)
		}
		g, _ = draft.DraftGrants()
	}
	return Check(doc, g)
}

func TestTheBundleTieHoldsTheDelegationsRolesAgentsAndAccountsToThePolicys(t *testing.T) {
	deploy := func(g bundle.Grants) bundle.Delegation { d, _ := g.Delegations.Get("deploy"); return d }
	otherDelegation := func(hosts string, accounts ...string) bundle.Delegation {
		return bundle.Delegation{Keys: canon.NewList(keyLine(t, 15)), Quorum: 1, Expires: 1_900_000_000,
			Scope: bundle.DelegationScope{Hosts: canon.NewList(hosts), Kinds: canon.NewList("cert"), Accounts: canon.NewList(accounts...)}}
	}
	withDeploy := func(g *bundle.Grants, change func(d *bundle.Delegation)) {
		d := deploy(*g)
		change(&d)
		g.Delegations = put(t, g.Delegations, "deploy", d)
	}
	withOps := func(g *bundle.Grants, change func(r *bundle.AccessRole)) {
		r, _ := g.Roles.Get("ops")
		change(&r)
		g.Roles = put(t, g.Roles, "ops", r)
	}
	withLine := func(g *bundle.Grants, l bundle.Line) {
		a, _ := g.Accounts.Get("deploy")
		a.Bounded = canon.NewList(append(values(a.Bounded), l)...)
		g.Accounts = put(t, g.Accounts, "deploy", a)
	}
	for _, row := range []struct {
		name       string
		field      string
		policy     func(d *policydoc.Doc)
		change     func(g *bundle.Grants)
		skipFormat bool
	}{
		{name: "the document that the compile writes, with its lists in another order and fewer entries than the policy has"},
		{name: "a policy whose admin key lines have a comment that the compile leaves out", policy: func(d *policydoc.Doc) {
			var keys []policydoc.AdminKey
			for _, k := range d.AdminKeys.All() {
				k.Key += " " + k.Label
				keys = append(keys, k)
			}
			d.AdminKeys = canon.NewList(keys...)
		}},
		{name: "a policy that repeats an item that the compile writes once", policy: func(d *policydoc.Doc) {
			r, _ := d.Hosts.At(0).Value.Roles.Get("ops")
			r.Groups = canon.NewList("staff", "ops", "staff")
			s1 := d.Hosts.At(0).Value
			s1.Roles = put(t, s1.Roles, "ops", r)
			d.Hosts = put(t, d.Hosts, "s1", s1)
		}},

		{name: "another root account", field: "root_account", change: func(g *bundle.Grants) { g.RootAccount = "rescue2" }},
		{name: "no root account on a server that has one", field: "root_account", change: func(g *bundle.Grants) { g.RootAccount, g.BreakGlassAccount = "", "" }},
		{name: "another break glass account", field: "break_glass_account", change: func(g *bundle.Grants) { g.BreakGlassAccount = "bob" }},
		{name: "a break glass account when the policy has no emergency keys", field: "break_glass_account",
			policy: func(d *policydoc.Doc) { d.BreakGlass = canon.List[string]{} },
			change: func(g *bundle.Grants) { g.BreakGlass = canon.List[string]{} }},

		{name: "a delegation that the policy never gave, for root", field: `delegation "evil" is no delegation`, change: func(g *bundle.Grants) {
			g.Delegations = put(t, g.Delegations, "evil", otherDelegation("s1", "root"))
		}},
		{name: "a delegation for root that the policy gave to another server, rewritten for this one", field: `delegation "other" is a delegation of the policy that does not cover`, change: func(g *bundle.Grants) {
			g.Delegations = put(t, g.Delegations, "other", otherDelegation("s1", "deploy", names.RootAccount))
		}},
		{name: "a delegation that also names another server", field: "hosts", change: func(g *bundle.Grants) {
			withDeploy(g, func(d *bundle.Delegation) { d.Scope.Hosts = canon.NewList("s1", "s2") })
		}},
		{name: "a delegation with another key", field: "keys", change: func(g *bundle.Grants) {
			withDeploy(g, func(d *bundle.Delegation) { d.Keys = canon.NewList(keyLine(t, 13), keyLine(t, 8)) })
		}},
		{name: "a delegation with another quorum", field: "quorum", change: func(g *bundle.Grants) { withDeploy(g, func(d *bundle.Delegation) { d.Quorum = 2 }) }},
		{name: "a delegation that expires later", field: "expires", change: func(g *bundle.Grants) { withDeploy(g, func(d *bundle.Delegation) { d.Expires++ }) }},
		{name: "a delegation that signs policy documents too", field: "kinds", change: func(g *bundle.Grants) {
			withDeploy(g, func(d *bundle.Delegation) { d.Scope.Kinds = canon.NewList("cert", "policy") })
		}},
		{name: "a delegation for the account root", field: "accounts", change: func(g *bundle.Grants) {
			withDeploy(g, func(d *bundle.Delegation) { d.Scope.Accounts = canon.NewList("deploy", "web", names.RootAccount) })
		}},

		{name: "a role of the policy that no account or delegation of the bundle reaches", field: "which no account or delegation of the bundle reaches", change: func(g *bundle.Grants) {
			g.Roles = put(t, g.Roles, "viewer", bundle.AccessRole{Account: "viewer"})
		}},
		{name: "a role that the policy does not have", field: `role "root-shell" is no role`, change: func(g *bundle.Grants) {
			g.Roles = put(t, g.Roles, "root-shell", bundle.AccessRole{Account: "ops2", Sudo: canon.NewList(tieUptime)})
		}},
		{name: "a role of the policy that the server's own object replaces, as the global role", field: "groups", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) {
				r.Groups, r.Sudo = canon.NewList("adm", "www-data"), canon.NewList(tieUptime, "/usr/bin/df")
			})
		}},
		{name: "a role of another account", field: "account", change: func(g *bundle.Grants) { withOps(g, func(r *bundle.AccessRole) { r.Account = "ops2" }) }},
		{name: "a role with a group more", field: "groups", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) { r.Groups = canon.NewList("ops", "staff", "docker") })
		}},
		{name: "a role with a sudo command more", field: "sudo", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) { r.Sudo = canon.NewList(tieUptime, "/usr/bin/dd") })
		}},
		{name: "a role with another run-as user", field: "sudo_as", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) {
				r.SudoAs = put(t, r.SudoAs, "backup", canon.NewList("/usr/bin/tar"))
			})
		}},
		{name: "a role without a run-as user that the policy's role has", field: "sudo_as", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) { r.SudoAs = canon.Entries[canon.List[string]]{} })
		}},
		{name: "a role with a command more as the same run-as user", field: "sudo_as", change: func(g *bundle.Grants) {
			withOps(g, func(r *bundle.AccessRole) {
				r.SudoAs = put(t, r.SudoAs, "postgres", canon.NewList("/usr/bin/psql", "/usr/bin/pg_dump"))
			})
		}},

		{name: "an agent that the policy does not have", field: `agent "intruder" is no agent`, change: func(g *bundle.Grants) {
			g.Agents = put(t, g.Agents, "intruder", bundle.Agent{Keys: canon.NewList(keyLine(t, 8))})
		}},
		{name: "an agent with another key", field: `agent "ci" does not have`, change: func(g *bundle.Grants) {
			g.Agents = put(t, g.Agents, "ci", bundle.Agent{Keys: canon.NewList(keyLine(t, 8))})
		}},
		{name: "an agent with its key and another", field: `agent "ci" does not have`, change: func(g *bundle.Grants) {
			g.Agents = put(t, g.Agents, "ci", bundle.Agent{Keys: canon.NewList(keyLine(t, 10), keyLine(t, 8))})
		}},

		{name: "a line of a delegation with a command outside its commands", field: "which the policy's delegation does not allow", change: func(g *bundle.Grants) {
			withLine(g, bundle.Line{CA: "deploy", Principal: "deploy@s1", Command: "/usr/bin/whoami"})
		}},
		{name: "a line of a delegation that forces no command, when its commands are listed", field: "which the policy's delegation does not allow", change: func(g *bundle.Grants) {
			withLine(g, bundle.Line{CA: "deploy", Principal: "deploy@s1"})
		}},
		{name: "a line of a CA that is no delegation of the policy", field: "no delegation of the policy", skipFormat: true, change: func(g *bundle.Grants) {
			withLine(g, bundle.Line{CA: "ghost", Principal: "deploy@s1", Command: tieUptime})
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			doc, g := tieRulesPolicy(t), tieRulesGrants(t)
			if row.policy != nil {
				row.policy(&doc)
			}
			if row.change != nil {
				row.change(&g)
			}
			err := tiedErr(t, doc, g, row.skipFormat)
			if row.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrShape) || !strings.Contains(err.Error(), row.field) {
				t.Errorf("got %v, want %v that names %q", err, ErrShape, row.field)
			}
		})
	}
}

func TestEveryFieldOfAGrantsDocumentIsTiedOrNamedAsNotTied(t *testing.T) {
	tied := []string{"tenant", "server", "expires", "admin_keys", "admin_threshold", "recovery_keys", "read_keys", "routine_ca", "routine_ca_operator",
		"narrowing_key", "sync_keys", "routine_sync_hours", "break_glass", "root_account", "break_glass_account", "agents", "delegations", "roles"}
	notTied := []string{"version", "previous", "confirm_by", "host_cert", "host_cert_keep", "accounts"}
	typ := reflect.TypeFor[bundle.Grants]()
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("bundle"), ",")
		if slices.Contains(tied, name) == slices.Contains(notTied, name) {
			t.Errorf("the field %q of a grants document is in both lists of this test or in neither", name)
		}
	}
	if n := len(tied) + len(notTied); n != typ.NumField() {
		t.Errorf("this test names %d fields, and a grants document has %d", n, typ.NumField())
	}
}
