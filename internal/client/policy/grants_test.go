package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func keyed(t *testing.T, text string) string {
	t.Helper()
	for n := 10; n < 40; n++ {
		text = strings.ReplaceAll(text, fmt.Sprintf("<k%d>", n), keyN(t, n))
	}
	return text
}

func compileFile(t *testing.T, text string, mod func(*Sources)) (File, policydoc.Doc) {
	t.Helper()
	f, found := Decode([]byte(keyed(t, text)))
	if len(found) > 0 {
		t.Fatalf("decode: %v", strs(found))
	}
	s := headSources(t)
	if mod != nil {
		mod(&s)
	}
	doc, _, err := Compile(f, s)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return f, doc
}

func wantGrants(t *testing.T, server string, edit func(*bundle.Grants)) []byte {
	t.Helper()
	s := headSources(t)
	g := bundle.Grants{
		Tenant: s.Tenant, Server: server, Version: 1, Expires: s.Expires,
		AdminKeys:      bundle.NewList(slices.Sorted(slices.Values([]string{keyN(t, 1), keyN(t, 2)}))...),
		AdminThreshold: 2, ReadKeys: bundle.NewList(keyN(t, 3)),
		RoutineCA: keyN(t, 4), RoutineCAOperator: "customer", NarrowingKey: keyN(t, 6), SyncKeys: bundle.NewList(keyN(t, 7)),
	}
	edit(&g)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatalf("the expected document of %s is refused: %v", server, err)
	}
	return raw
}

func accounts(t *testing.T, pairs ...bundle.Entry[bundle.Account]) bundle.Entries[bundle.Account] {
	t.Helper()
	return ents(t, pairs...)
}

func acct(name string, a bundle.Account) bundle.Entry[bundle.Account] {
	return bundle.Entry[bundle.Account]{Name: name, Value: a}
}

const headHash = "sha256:" + "abababababababababababababababababababababababababababababababab"

func signedBy(t *testing.T, n ...int) []ssh.PublicKey {
	t.Helper()
	var out []ssh.PublicKey
	for _, i := range n {
		k, err := names.KeyLine(keyN(t, i))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func headOf(t *testing.T, server string, pairs ...bundle.Entry[bundle.Account]) Head {
	t.Helper()
	return Head{
		Hash:    headHash,
		Grants:  bundle.Grants{Tenant: headSources(t).Tenant, Server: server, Version: 4, AdminThreshold: 2, Accounts: accounts(t, pairs...)},
		Signers: signedBy(t, 1, 2),
	}
}

func withHead(h Head, edit func(*Head)) Head {
	edit(&h)
	return h
}

func delegatedTo(t *testing.T, principals ...string) bundle.Entries[bundle.List[string]] {
	t.Helper()
	return ents(t, bundle.Entry[bundle.List[string]]{Name: "d", Value: bundle.NewList(principals...)})
}

func agentOf(name string, key string) bundle.Entry[bundle.Agent] {
	return bundle.Entry[bundle.Agent]{Name: name, Value: bundle.Agent{Keys: bundle.NewList(key)}}
}

const variantsFile = `hosts:
  web1: {tags: [web]}
  db1: {tags: [db]}
agents:
  plain: {key: <k10>}
  fenced: {key: <k11>, from: 198.51.100.0/24}
roles:
  reader: {account: reader}
  writer: {account: writer}
grants:
  - {who: plain, as: reader, on: "*"}
  - {who: fenced, as: writer, on: "tag:db", command: /usr/bin/id}
  - {who: fenced, as: writer, on: db1, command: /usr/bin/id, ttl: 5m}
  - {who: fenced, as: writer, on: db1, command: /usr/bin/uptime}
  - {who: owner, as: ops, on: web1}
  - {who: owner, as: root, on: web1}
delegations:
  deploy:
    keys: [<k12>]
    quorum: 1
    expires: 2027-03-01T00:00:00Z
    scope: {hosts: ["tag:web"], kinds: [cert], accounts: [reader, extra], agents: [plain], commands: [/usr/bin/b, /usr/bin/a]}
  lead:
    keys: [<k13>]
    quorum: 1
    expires: 2027-03-01T00:00:00Z
    scope: {hosts: [db1], kinds: [policy], accounts: [writer]}
`

const rootAccountFile = `hosts:
  web1: {}
  db1: {root_account: rescue, target: ops@db1.example.test}
agents:
  a: {key: <k10>}
roles:
  r: {account: deploy}
grants:
  - {who: owner, as: root, on: "*"}
  - {who: a, as: root, on: web1, envelope: true, ttl: 15m, commands: [/usr/bin/id]}
  - {who: a, as: r, on: "*"}
delegations:
  d:
    keys: [<k12>]
    quorum: 1
    expires: 2027-03-01T00:00:00Z
    scope: {hosts: ["*"], kinds: [cert], accounts: [root, deploy], commands: [/usr/bin/id]}
`

func TestCompileGrantsFollowsTheTableForEachSource(t *testing.T) {
	ciLine := bundle.Line{CA: "ci", Principal: "deploy@web1", Command: "/usr/local/bin/deploy"}
	ci := bundle.Delegation{Keys: bundle.NewList(ciKey), Quorum: 1, Expires: 1803859200, Scope: bundle.DelegationScope{Hosts: bundle.NewList("web1"), Kinds: bundle.NewList("cert"), Accounts: bundle.NewList("deploy")}}
	deployRole := bundle.AccessRole{Account: "deploy", Groups: bundle.NewList("www-data"), Sudo: bundle.NewList("/usr/bin/systemctl reload nginx")}
	dbaRole := bundle.AccessRole{Account: "dba", SudoAs: ents(t, bundle.Entry[bundle.List[string]]{Name: "postgres", Value: bundle.NewList("/usr/bin/pg_dump --schema-only")})}
	fenced := "192.0.2.0/24"
	deployDelegation := bundle.Delegation{Keys: bundle.NewList(keyN(t, 12)), Quorum: 1, Expires: 1803859200, Scope: bundle.DelegationScope{Hosts: bundle.NewList("web1"), Kinds: bundle.NewList("cert"), Accounts: bundle.NewList("extra", "reader")}}
	deployLines := bundle.NewList(bundle.Line{CA: "deploy", Principal: "extra@web1", Command: "/usr/bin/a"}, bundle.Line{CA: "deploy", Principal: "extra@web1", Command: "/usr/bin/b"})
	readerLines := bundle.NewList(bundle.Line{CA: "deploy", Principal: "reader@web1", Command: "/usr/bin/a"}, bundle.Line{CA: "deploy", Principal: "reader@web1", Command: "/usr/bin/b"})
	writerLines := bundle.NewList(
		bundle.Line{CA: "routine", Principal: "writer@db1", Command: "/usr/bin/id", From: "198.51.100.0/24"},
		bundle.Line{CA: "routine", Principal: "writer@db1", Command: "/usr/bin/uptime", From: "198.51.100.0/24"})
	tests := []struct {
		name string
		file string
		want map[string][]byte
	}{
		{"the example of policy-file.md", readExample(t), map[string][]byte{
			"web1": wantGrants(t, "web1", func(g *bundle.Grants) {
				g.BreakGlass, g.RoutineSyncHours = bundle.NewList(emergencyKey), 24
				g.Agents = ents(t, agentOf("build-agent", buildAgentKey))
				g.Roles = ents(t, bundle.Entry[bundle.AccessRole]{Name: "deploy", Value: deployRole})
				g.Delegations = ents(t, bundle.Entry[bundle.Delegation]{Name: "ci", Value: ci})
				g.Accounts = accounts(t,
					acct("deploy", bundle.Account{Bounded: bundle.NewList(ciLine, bundle.Line{CA: "routine", Principal: "deploy@web1", From: fenced})}),
					acct("ops", bundle.Account{AdminPrincipals: bundle.NewList("ops@web1")}),
					acct("root", bundle.Account{Bounded: bundle.NewList(bundle.Line{CA: "routine", Principal: "root@web1", Command: "/usr/bin/id -un"})}))
			}),
			"db1": wantGrants(t, "db1", func(g *bundle.Grants) {
				g.BreakGlass, g.RoutineSyncHours = bundle.NewList(emergencyKey), 24
				g.RootAccount, g.BreakGlassAccount = "rescue", "ops"
				g.Agents = ents(t, agentOf("build-agent", buildAgentKey))
				g.Roles = ents(t, bundle.Entry[bundle.AccessRole]{Name: "dba", Value: dbaRole})
				g.Accounts = accounts(t,
					acct("dba", bundle.Account{Bounded: bundle.NewList(bundle.Line{CA: "routine", Principal: "dba@db1", From: fenced})}),
					acct("ops", bundle.Account{AdminPrincipals: bundle.NewList("ops@db1")}),
					acct("rescue", bundle.Account{AdminPrincipals: bundle.NewList("rescue@db1")}))
			}),
		}},
		{"each kind of source on hosts that it covers only in part", variantsFile, map[string][]byte{
			"web1": wantGrants(t, "web1", func(g *bundle.Grants) {
				g.Agents = ents(t, agentOf("plain", keyN(t, 10)))
				g.Roles = ents(t, bundle.Entry[bundle.AccessRole]{Name: "reader", Value: bundle.AccessRole{Account: "reader"}})
				g.Delegations = ents(t, bundle.Entry[bundle.Delegation]{Name: "deploy", Value: deployDelegation})
				g.Accounts = accounts(t,
					acct("extra", bundle.Account{Bounded: deployLines}),
					acct("ops", bundle.Account{AdminPrincipals: bundle.NewList("ops@web1")}),
					acct("reader", bundle.Account{RoutinePrincipals: bundle.NewList("reader@web1"), Bounded: readerLines}),
					acct("root", bundle.Account{AdminPrincipals: bundle.NewList("root@web1")}))
			}),
			"db1": wantGrants(t, "db1", func(g *bundle.Grants) {
				g.Agents = ents(t, agentOf("fenced", keyN(t, 11)), agentOf("plain", keyN(t, 10)))
				g.Roles = ents(t,
					bundle.Entry[bundle.AccessRole]{Name: "reader", Value: bundle.AccessRole{Account: "reader"}},
					bundle.Entry[bundle.AccessRole]{Name: "writer", Value: bundle.AccessRole{Account: "writer"}})
				g.Delegations = ents(t, bundle.Entry[bundle.Delegation]{Name: "lead", Value: bundle.Delegation{Keys: bundle.NewList(keyN(t, 13)), Quorum: 1, Expires: 1803859200,
					Scope: bundle.DelegationScope{Hosts: bundle.NewList("db1"), Kinds: bundle.NewList("policy"), Accounts: bundle.NewList("writer")}}})
				g.Accounts = accounts(t,
					acct("reader", bundle.Account{RoutinePrincipals: bundle.NewList("reader@db1")}),
					acct("writer", bundle.Account{Bounded: writerLines}))
			}),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, doc := compileFile(t, tt.file, nil)
			got, found := CompileGrants(f, doc, nil)
			for _, finding := range found {
				if !finding.Warning {
					t.Errorf("finding: %v", finding)
				}
			}
			if len(got) != len(tt.want) {
				t.Fatalf("%d documents, want %d", len(got), len(tt.want))
			}
			for _, hg := range got {
				if !bytes.Equal(hg.Raw, tt.want[hg.Server]) {
					t.Errorf("%s:\n%s\nwant:\n%s", hg.Server, hg.Raw, tt.want[hg.Server])
				}
			}
		})
	}
}

func grantHeld(doc policydoc.Doc, host policydoc.Host, g policydoc.Grant, hg HostGrants) bool {
	has := func(account string, pick func(bundle.Account) bundle.List[string], principal string) bool {
		a, _ := hg.Grants.Accounts.Get(account)
		return canon.ListHas(pick(a), principal)
	}
	admin := func(a bundle.Account) bundle.List[string] { return a.AdminPrincipals }
	routine := func(a bundle.Account) bundle.List[string] { return a.RoutinePrincipals }
	bounded := func(account string, l bundle.Line) bool {
		a, _ := hg.Grants.Accounts.Get(account)
		return canon.ListHas(a.Bounded, l)
	}
	principal := func(account string) string { return account + "@" + hg.Server }
	switch {
	case g.Envelope:
		held := true
		for _, command := range g.Commands.All() {
			held = held && bounded("root", bundle.Line{CA: "routine", Principal: principal("root"), Command: command})
		}
		return held
	case g.Who == policydoc.OwnerWho || g.Approval == "required":
		return has(g.As, admin, principal(g.As))
	}
	role, ok := host.Roles.Get(g.As)
	if !ok {
		role, _ = doc.Roles.Get(g.As)
	}
	agent, _ := doc.Agents.Get(g.Who)
	if g.Command == "" && agent.From == "" {
		return has(role.Account, routine, principal(role.Account))
	}
	return bounded(role.Account, bundle.Line{CA: "routine", Principal: principal(role.Account), Command: g.Command, From: agent.From})
}

func TestCompileGrantsHoldsEachSourceOnExactlyTheHostsThatItCovers(t *testing.T) {
	files := map[string]string{
		"the example of policy-file.md":                            readExample(t),
		"each kind of source on hosts that it covers only in part": variantsFile,
		"lines for root on hosts with and without a root account":  rootAccountFile,
	}
	for name, text := range files {
		t.Run(name, func(t *testing.T) {
			f, doc := compileFile(t, text, nil)
			got, found := CompileGrants(f, doc, nil)
			for _, finding := range found {
				if !finding.Warning {
					t.Fatalf("finding: %v", finding)
				}
			}
			if len(got) != doc.Hosts.Len() {
				t.Fatalf("%d documents for %d hosts", len(got), doc.Hosts.Len())
			}
			for _, hg := range got {
				if _, err := bundle.ParseDraft(bundle.KindGrants, hg.Raw); err != nil {
					t.Errorf("%s: %v", hg.Server, err)
				}
				if err := signer.CheckBundleTie(doc, hg.Grants); err != nil {
					t.Errorf("%s: %v", hg.Server, err)
				}
				host, _ := doc.Hosts.Get(hg.Server)
				leftOut := func(account string) bool { return account == names.RootAccount && host.RootAccount != "" }
				for _, g := range doc.Grants.All() {
					if want := policydoc.MatchHost(g.On, hg.Server, host) && !leftOut(g.As); grantHeld(doc, host, g, hg) != want {
						t.Errorf("%s: the grant of %s as %s on %s is held %v, want %v", hg.Server, g.Who, g.As, g.On, !want, want)
					}
				}
				for d := range doc.Delegations.All() {
					if !canon.ListHas(d.Value.Scope.Kinds, "cert") {
						continue
					}
					for _, account := range d.Value.Scope.Accounts.All() {
						for _, command := range commandsOrNone(d.Value.Scope.Commands) {
							a, _ := hg.Grants.Accounts.Get(account)
							line := bundle.Line{CA: d.Name, Principal: account + "@" + hg.Server, Command: command}
							if want := doc.CoversHost(d.Value.Scope.Hosts, hg.Server) && !leftOut(account); canon.ListHas(a.Bounded, line) != want {
								t.Errorf("%s: the cert line of %s for %s is held %v, want %v", hg.Server, d.Name, account, !want, want)
							}
						}
					}
				}
			}
		})
	}
}

func TestTheCompileGivesTheOwnerExactlyOwnerLogins(t *testing.T) {
	tests := []struct {
		name string
		file string
		want []string
	}{
		{"as ops on every server", "hosts:\n  web1: {tags: [web]}\n  web2: {tags: [web]}\n  db1: {tags: [db]}\ngrants:\n  - {who: owner, as: ops, on: \"*\"}\n",
			[]string{"ops@db1", "ops@web1", "ops@web2"}},
		{"root on every server, and the root account of the 1 that has one",
			"hosts:\n  web1: {}\n  db1: {root_account: rescue, target: ops@db1.example.test}\ngrants:\n  - {who: owner, as: root, on: \"*\"}\n  - {who: owner, as: rescue, on: db1}\n",
			[]string{"rescue@db1", "root@web1"}},
		{"a tag and a name cover only those servers",
			"hosts:\n  web1: {tags: [web]}\n  db1: {tags: [db]}\n  db2: {tags: [db]}\ngrants:\n  - {who: owner, as: ops, on: \"tag:web\"}\n  - {who: owner, as: ops, on: db1}\n",
			[]string{"ops@db1", "ops@web1"}},
		{"2 grants that give the same login", "hosts:\n  web1: {tags: [web]}\ngrants:\n  - {who: owner, as: ops, on: web1}\n  - {who: owner, as: ops, on: \"tag:web\"}\n",
			[]string{"ops@web1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, doc := compileFile(t, tc.file, nil)
			got, found := CompileGrants(f, doc, nil)
			for _, finding := range found {
				if !finding.Warning {
					t.Fatalf("finding: %v", finding)
				}
			}
			var principals []string
			for _, hg := range got {
				for a := range hg.Grants.Accounts.All() {
					for _, p := range a.Value.AdminPrincipals.All() {
						principals = append(principals, p)
					}
				}
			}
			slices.Sort(principals)
			principals = slices.Compact(principals)
			if want := policydoc.OwnerLogins(doc); !slices.Equal(want, tc.want) || !slices.Equal(principals, want) {
				t.Errorf("the compile gives the owner %q, OwnerLogins gives %q, and the file means %q", principals, want, tc.want)
			}
		})
	}
}

func TestSealedRefusesADocumentThatIsNotTiedToThePolicy(t *testing.T) {
	f, doc := compileFile(t, "hosts:\n  web1: {}\n", nil)
	got, found := CompileGrants(f, doc, nil)
	if len(found) > 0 || len(got) != 1 {
		t.Fatalf("%d documents, findings %v", len(got), strs(found))
	}
	if _, _, err := sealed(doc, got[0].Grants); err != nil {
		t.Fatalf("the compiled document is refused: %v", err)
	}
	moved := got[0].Grants
	moved.Expires++
	if _, _, err := sealed(doc, moved); !errors.Is(err, signer.ErrShape) {
		t.Errorf("a document with another expiry gives %v, want one that wraps signer.ErrShape", err)
	}
}

func TestCompileGrantsWritesTheAdminKeysOfKindRecoveryAsRecoveryKeys(t *testing.T) {
	f, doc := compileFile(t, "hosts:\n  web1: {}\n", func(s *Sources) {
		s.AdminKeys = policydoc.NewList(
			policydoc.AdminKey{Key: keyN(t, 1), Label: "laptop", Kind: "se"},
			policydoc.AdminKey{Key: keyN(t, 2), Label: "phone", Kind: "recovery"})
	})
	got, found := CompileGrants(f, doc, nil)
	if len(found) > 0 || len(got) != 1 {
		t.Fatalf("%d documents, findings %v", len(got), strs(found))
	}
	want := wantGrants(t, "web1", func(g *bundle.Grants) { g.RecoveryKeys = bundle.NewList(keyN(t, 2)) })
	if !bytes.Equal(got[0].Raw, want) {
		t.Errorf("the compiled document is\n%s\nwant\n%s", got[0].Raw, want)
	}
}

func TestCompileGrantsReportsEachRefusalAndWarningAtItsLine(t *testing.T) {
	const delegation = "  d:\n    keys: [<k21>]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n"
	const agent = "agents:\n  a: {key: <k20>}\n"
	noCA := func(s *Sources) { s.RoutineCA, s.RoutineCAOperator, s.CAHost = "", "", policydoc.CAHost{} }
	tests := []struct {
		name  string
		file  string
		mod   func(*Sources)
		heads map[string]Head
		want  []string
	}{
		{"an envelope grant on a host with a root account",
			"hosts:\n  db1: {root_account: rescue}\n" + agent + "grants:\n  - {who: a, as: root, on: db1, envelope: true, ttl: 15m, commands: [/usr/bin/id]}\n", nil, nil,
			[]string{`policy.yaml:6: host "db1" has the root account "rescue", where root can't log in, so the envelope grant would open nothing there (Invalid)`}},
		{"a policy scope that names an account that reaches root",
			"hosts:\n  web1: {}\nroles:\n  r: {account: deploy, sudo: [\"/usr/bin/id\"]}\ndelegations:\n" + delegation + "    scope: {hosts: [web1], kinds: [policy], accounts: [deploy]}\n", nil, nil,
			[]string{`policy.yaml:10: host "web1": bundle: breaks a rule of the format: delegation "d" signs documents, and its account "deploy" reaches root, because role "r" has sudo (Invalid)`}},
		{"a routine grant when the policy has no routine CA",
			"hosts:\n  web1: {}\n" + agent + "roles:\n  r: {account: deploy}\ngrants:\n  - {who: a, as: r, on: web1}\n", noCA, nil,
			[]string{`policy.yaml:8: host "web1": bundle: breaks a rule of the format: account "deploy": a routine principal, and the document has no routine CA (Invalid)`}},
		{"a delegated principal carried from the head when the policy has no routine CA",
			"hosts:\n  web1: {}\ndelegations:\n" + delegation + "    scope: {hosts: [web1], kinds: [policy], accounts: [deploy]}\n", noCA,
			map[string]Head{"web1": headOf(t, "web1", acct("deploy", bundle.Account{Delegated: delegatedTo(t, "deploy@web1")}))},
			[]string{`policy.yaml:8: host "web1": bundle: breaks a rule of the format: account "deploy": a delegated principal, and the document has no routine CA (Invalid)`}},
		{"a role with a sudo command that the format refuses, on 2 hosts that both have it",
			"hosts:\n  web1: {}\n  web2: {}\nroles:\n  r: {account: deploy, sudo: [\"/usr/bin/x *\"]}\n", nil, nil,
			[]string{`policy.yaml:5: bundle: bad name: sudo command "/usr/bin/x *" (Name)`}},
		{"a host's own version of a role with a sudo command that the format refuses, beside a global role that it accepts",
			"hosts:\n  web1:\n    roles:\n      r: {account: deploy, sudo: [\"/usr/bin/x *\"]}\nroles:\n  r: {account: deploy}\n", nil, nil,
			[]string{`policy.yaml:4: bundle: bad name: sudo command "/usr/bin/x *" (Name)`}},
		{"a head that is another server's", "hosts:\n  web1: {}\n", nil, map[string]Head{"web1": headOf(t, "web2")},
			[]string{`policy.yaml:2: the grants head of host "web1" is not a document of this tenant and host, with a version and a hash (Invalid)`}},
		{"a head that is another tenant's", "hosts:\n  web1: {}\n", nil, map[string]Head{"web1": withHead(headOf(t, "web1"), func(h *Head) { h.Grants.Tenant = tenantB })},
			[]string{`policy.yaml:2: the grants head of host "web1" is not a document of this tenant and host, with a version and a hash (Invalid)`}},
		{"a head with no hash", "hosts:\n  web1: {}\n", nil, map[string]Head{"web1": withHead(headOf(t, "web1"), func(h *Head) { h.Hash = "" })},
			[]string{`policy.yaml:2: the grants head of host "web1" is not a document of this tenant and host, with a version and a hash (Invalid)`}},
		{"a head with no version", "hosts:\n  web1: {}\n", nil, map[string]Head{"web1": withHead(headOf(t, "web1"), func(h *Head) { h.Grants.Version = 0 })},
			[]string{`policy.yaml:2: the grants head of host "web1" is not a document of this tenant and host, with a version and a hash (Invalid)`}},
		{"an owner grant as root that covers only hosts with a root account",
			"hosts:\n  db1: {root_account: rescue}\ngrants:\n  - {who: owner, as: root, on: db1}\n", nil, nil,
			[]string{`policy.yaml:4: warning: host "db1" has the root account "rescue", where root can't log in, so there is no line for root on it`, `policy.yaml:4: every host it covers has a root account, where root can't log in, so it gives no line on any (Invalid)`}},
		{"an owner grant as root that covers a host with a root account and 1 without",
			"hosts:\n  web1: {}\n  db1: {root_account: rescue}\ngrants:\n  - {who: owner, as: root, on: \"*\"}\n", nil, nil,
			[]string{`policy.yaml:5: warning: host "db1" has the root account "rescue", where root can't log in, so there is no line for root on it`}},
		{"a cert delegation for root on hosts that all have a root account",
			"hosts:\n  db1: {root_account: rescue}\ndelegations:\n" + delegation + "    scope: {hosts: [db1], kinds: [cert], accounts: [root], commands: [/usr/bin/id]}\n", nil, nil,
			[]string{`policy.yaml:8: warning: host "db1" has the root account "rescue", where root can't log in, so there is no line for root on it`, `policy.yaml:8: every host it covers has a root account, where root can't log in, so it gives no line on any (Invalid)`}},
		{"a cert delegation for root on a host with a root account and 1 without",
			"hosts:\n  web1: {}\n  db1: {root_account: rescue}\ndelegations:\n" + delegation + "    scope: {hosts: [\"*\"], kinds: [cert], accounts: [root], commands: [/usr/bin/id]}\n", nil, nil,
			[]string{`policy.yaml:9: warning: host "db1" has the root account "rescue", where root can't log in, so there is no line for root on it`}},
		{"a cert delegation with no command on an account that reaches root",
			"hosts:\n  web1: {}\nroles:\n  r: {account: deploy, sudo: [\"/usr/bin/id\"]}\ndelegations:\n" + delegation + "    scope: {hosts: [web1], kinds: [cert], accounts: [deploy]}\n", nil, nil,
			[]string{`policy.yaml:10: host "web1": bundle: breaks a rule of the format: account "deploy": a bounded line of delegation "d" has no command, and the account reaches root, because role "r" has sudo (Invalid)`}},
		{"a routine principal beside a routine line that forces a command on the same account",
			"hosts:\n  web1: {}\nagents:\n  plain: {key: <k20>}\n  fenced: {key: <k21>, from: 198.51.100.0/24}\nroles:\n  r: {account: deploy}\ngrants:\n  - {who: plain, as: r, on: web1}\n  - {who: fenced, as: r, on: web1, command: /usr/bin/id}\n", nil, nil,
			[]string{`policy.yaml:10: warning: on host "web1", account "deploy" also has a login that forces no command, so the command "/usr/bin/id" is not enforced there`}},
		{"a delegated principal carried from the head beside a routine line that forces a command on the same account",
			"hosts:\n  web1: {}\nagents:\n  fenced: {key: <k20>, from: 198.51.100.0/24}\nroles:\n  r: {account: deploy}\ngrants:\n  - {who: fenced, as: r, on: web1, command: /usr/bin/id}\ndelegations:\n" + delegation + "    scope: {hosts: [web1], kinds: [policy], accounts: [deploy]}\n", nil,
			map[string]Head{"web1": headOf(t, "web1", acct("deploy", bundle.Account{Delegated: delegatedTo(t, "deploy@web1")}))},
			[]string{`policy.yaml:8: warning: on host "web1", account "deploy" also has a login that forces no command, so the command "/usr/bin/id" is not enforced there`}},
		{"a routine line with no command beside a routine line that forces one on the same account",
			"hosts:\n  web1: {}\nagents:\n  plain: {key: <k20>}\n  fenced: {key: <k21>, from: 198.51.100.0/24}\nroles:\n  r: {account: deploy}\ngrants:\n  - {who: plain, as: r, on: web1, command: /usr/bin/id}\n  - {who: fenced, as: r, on: web1}\n", nil, nil,
			[]string{`policy.yaml:9: warning: on host "web1", account "deploy" also has a login that forces no command, so the command "/usr/bin/id" is not enforced there`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, doc := compileFile(t, tt.file, tt.mod)
			got, found := CompileGrants(f, doc, tt.heads)
			if len(found) != len(tt.want) {
				t.Fatalf("findings %v, want %d", strs(found), len(tt.want))
			}
			refused := false
			for i, w := range tt.want {
				if found[i].String() != w {
					t.Errorf("finding %d is %q, want %q", i, found[i], w)
				}
				refused = refused || !found[i].Warning
			}
			if refused && len(got) > 0 {
				t.Errorf("%d documents with a refusal, want none, because a document that a refusal touched lacks its line", len(got))
			}
		})
	}
}

func TestCompileGrantsCarriesTheHeadsDelegatedMapsWhilePolicyStillDelegates(t *testing.T) {
	scoped := func(scope string) string {
		return "hosts:\n  web1: {}\n  web2: {}\ndelegations:\n  d:\n    keys: [<k21>]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: " + scope + "\n"
	}
	head := headOf(t, "web1", acct("deploy", bundle.Account{Delegated: delegatedTo(t, "deploy@web1")}))
	tests := []struct {
		name string
		file string
		kept bool
	}{
		{"the delegation still has the policy kind and names the account and the server", scoped("{hosts: [web1], kinds: [policy], accounts: [deploy]}"), true},
		{"the delegation covers the server by a wildcard", scoped("{hosts: [\"*\"], kinds: [policy], accounts: [deploy]}"), true},
		{"the delegation is gone from the file", "hosts:\n  web1: {}\n  web2: {}\n", false},
		{"the delegation has lost the policy kind", scoped("{hosts: [web1], kinds: [cert], accounts: [deploy]}"), false},
		{"the delegation no longer names the account", scoped("{hosts: [web1], kinds: [policy], accounts: [other]}"), false},
		{"the delegation no longer covers the server", scoped("{hosts: [web2], kinds: [policy], accounts: [deploy]}"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, doc := compileFile(t, tt.file, nil)
			got, found := CompileGrants(f, doc, map[string]Head{"web1": head})
			if len(found) > 0 || len(got) != 2 {
				t.Fatalf("%d documents, findings %v", len(got), strs(found))
			}
			g := got[0].Grants
			if g.Server != "web1" || g.Version != 5 || g.Previous != headHash || got[1].Grants.Version != 1 || got[1].Grants.Previous != "" {
				t.Errorf("web1 is version %d after %q, web2 is version %d after %q", g.Version, g.Previous, got[1].Grants.Version, got[1].Grants.Previous)
			}
			a, _ := g.Accounts.Get("deploy")
			if kept := a.Delegated.Len() == 1; kept != tt.kept {
				t.Errorf("the delegated principals of deploy are carried: %v, want %v", kept, tt.kept)
			}
		})
	}
}

func TestCompileGrantsCarriesAHeadsPrincipalsOnlyWhenThePolicyBeingSignedKeysVouchForThem(t *testing.T) {
	const file = "hosts:\n  web1: {}\ndelegations:\n" +
		"  d:\n    keys: [<k21>]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [policy], accounts: [deploy, ops, svc]}\n" +
		"  e:\n    keys: [<k22>]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [policy], accounts: [deploy, ops, svc]}\n"
	const dropped = `host "web1": 6 delegated principals of its current grants document are dropped from the next one, because ` + unvouchedWhy
	keyTwo := func(threshold uint64) func(*Sources) {
		return func(s *Sources) {
			s.AdminKeys, s.AdminThreshold = policydoc.NewList(policydoc.AdminKey{Key: keyN(t, 2), Label: "phone", Kind: "software"}), threshold
		}
	}
	tests := []struct {
		name    string
		mod     func(*Sources)
		signers []int
		tied    uint64
		carried bool
	}{
		{"both keys of the policy signed it, under a tied threshold of 2", nil, []int{1, 2}, 2, true},
		{"1 key that the policy keeps signed it, and the policy and its tied policy both ask 1", keyTwo(1), []int{2}, 1, true},
		{"a publish that removes a signer, so that its threshold is 1 while the tied policy's is 2", keyTwo(1), []int{1, 2}, 2, false},
		{"1 key signed it under a tied threshold of 1, and the policy being signed asks 2", nil, []int{1}, 1, false},
		{"the same key is listed twice, under a tied threshold of 2", nil, []int{1, 1}, 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, doc := compileFile(t, file, tt.mod)
			pair := func(name string) bundle.Entry[bundle.List[string]] {
				return bundle.Entry[bundle.List[string]]{Name: name, Value: bundle.NewList(name + "@web1")}
			}
			delegated := ents(t, pair("d"), pair("e"))
			head := headOf(t, "web1", acct("deploy", bundle.Account{Delegated: delegated}), acct("ops", bundle.Account{Delegated: delegated}), acct("svc", bundle.Account{Delegated: delegated}))
			head.Grants.AdminThreshold, head.Signers = tt.tied, signedBy(t, tt.signers...)
			got, found := CompileGrants(f, doc, map[string]Head{"web1": head})
			if len(got) != 1 {
				t.Fatalf("%d documents, findings %v", len(got), strs(found))
			}
			carried := 0
			for a := range got[0].Grants.Accounts.All() {
				carried += a.Value.Delegated.Len()
			}
			switch {
			case tt.carried && (carried != 6 || len(found) != 0):
				t.Errorf("the document carries %d delegation entries, with findings %v, want 6 and none", carried, strs(found))
			case !tt.carried && (carried != 0 || len(found) != 1 || !found[0].Warning || !strings.Contains(found[0].String(), dropped)):
				t.Errorf("the document carries %d delegation entries, with findings %v, want none and the 1 warning %q", carried, strs(found), dropped)
			}
		})
	}
}
