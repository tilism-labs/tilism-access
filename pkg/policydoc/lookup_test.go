package policydoc

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func fidoTwinOf(t *testing.T, k ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	var plain struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(k.Marshal(), &plain); err != nil {
		t.Fatal(err)
	}
	twin, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, plain.Point, "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return twin
}

func TestHoldsSecretFindsAKeyInEveryKeyFieldByItsSecret(t *testing.T) {
	d := baseDoc()
	for n := 1; n <= 13; n++ {
		key := signerN(n).PublicKey()
		if n == 4 || n == 8 {
			key = p384SignerN(n).PublicKey()
		}
		if !d.HoldsSecret(key) {
			t.Errorf("key %d of baseDoc is not held", n)
		}
	}
	for _, tc := range []struct {
		name string
		key  ssh.PublicKey
		want bool
	}{
		{"the FIDO twin of an admin key", fidoTwinOf(t, signerN(1).PublicKey()), true},
		{"a key in no field", signerN(14).PublicKey(), false},
		{"no key", nil, false},
	} {
		if got := d.HoldsSecret(tc.key); got != tc.want {
			t.Errorf("%s: HoldsSecret = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestDelegationOfFindsTheDelegationThatListsAKey(t *testing.T) {
	d := baseDoc()
	d.Delegations = ents(append(slices.Collect(d.Delegations.All()), Entry[Delegation]{Name: "ci", Value: Delegation{
		Keys: NewList(keyN(14)), Quorum: 1, Expires: 1_900_000_000, Scope: Scope{Hosts: NewList("*"), Kinds: NewList("cert")},
	}})...)
	for _, row := range []struct {
		name string
		key  ssh.PublicKey
		want string
	}{
		{"the first key of a delegation", signerN(12).PublicKey(), "ops"},
		{"the second key of a delegation", signerN(13).PublicKey(), "ops"},
		{"a key of the next delegation", signerN(14).PublicKey(), "ci"},
		{"an admin key", signerN(1).PublicKey(), ""},
		{"an agent key", signerN(10).PublicKey(), ""},
		{"a key that the document does not hold", signerN(15).PublicKey(), ""},
		{"the FIDO twin of a delegate's key", fidoTwinOf(t, signerN(12).PublicKey()), ""},
		{"no key", nil, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			id, ok := d.DelegationOf(row.key)
			if id != row.want || ok != (row.want != "") {
				t.Errorf("DelegationOf = %q, %v; want %q, %v", id, ok, row.want, row.want != "")
			}
		})
	}
}

func TestHostDelegationFindsTheDelegationThatAHostHolds(t *testing.T) {
	d := baseDoc()
	hostDelegated(nil)(&d)
	for _, row := range []struct {
		name, host, want string
	}{
		{"a host that holds a delegation", "s1", "web1"},
		{"a host that holds none", "s2", ""},
		{"no host, which every ordinary delegation has", "", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			id, ok := d.HostDelegation(row.host)
			if id != row.want || ok != (row.want != "") {
				t.Errorf("HostDelegation(%q) = %q, %v; want %q, %v", row.host, id, ok, row.want, row.want != "")
			}
		})
	}
}

func TestMatchHostCoversWhatATargetNames(t *testing.T) {
	h := Host{Tags: NewList("web", "db")}
	for _, row := range []struct {
		on, name string
		want     bool
	}{
		{"*", "s1", true},
		{"s1", "s1", true},
		{"s2", "s1", false},
		{"tag:web", "s1", true},
		{"tag:cache", "s1", false},
		{"web", "s1", false},
	} {
		t.Run(row.on+" on "+row.name, func(t *testing.T) {
			if got := MatchHost(row.on, row.name, h); got != row.want {
				t.Errorf("MatchHost = %v; want %v", got, row.want)
			}
		})
	}
}

func TestLimitForPicksTheGrantThatCoversARequest(t *testing.T) {
	minutes := func(n int) time.Duration { return time.Duration(n) * time.Minute }
	for _, row := range []struct {
		name                          string
		edit                          func(d *Doc)
		agent, host, account, command string
		want                          RequestLimit
		ok                            bool
	}{
		{"an approval grant gives its max", nil, "agent-m", "s2", "root", "", RequestLimit{Max: minutes(30)}, true},
		{"a routine grant gives its ttl, its command and the role flag", nil, "agent-m", "s1", "logs", "/usr/bin/journalctl",
			RequestLimit{Max: minutes(30), Command: "/usr/bin/journalctl", Role: true}, true},
		{"a routine grant with another command", nil, "agent-m", "s1", "logs", "/bin/sh", RequestLimit{}, false},
		{"a routine grant with no ttl gives the default", func(d *Doc) {
			d.Grants = NewList(Grant{Who: "agent-n", As: "logs", On: "*"})
		}, "agent-n", "s1", "logs", "", RequestLimit{Max: time.Hour, Role: true}, true},
		{"the longest of 2 grants", func(d *Doc) {
			d.Grants = NewList(append(items(d.Grants), Grant{Who: "agent-m", As: "logs", On: "s1", TTL: 7200, Command: "/usr/bin/journalctl"})...)
		}, "agent-m", "s1", "logs", "/usr/bin/journalctl", RequestLimit{Max: 2 * time.Hour, Command: "/usr/bin/journalctl", Role: true}, true},
		{"an approval grant wins over a longer routine grant of the same name", func(d *Doc) {
			d.Grants = NewList(
				Grant{Who: "agent-m", As: "deploy", On: "s1", Approval: "required", Max: 600},
				Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 7200},
			)
		}, "agent-m", "s1", "deploy", "", RequestLimit{Max: minutes(10)}, true},
		{"a host that the grant does not cover", nil, "agent-m", "s1", "root", "", RequestLimit{}, false},
		{"a host that the document does not have", nil, "agent-m", "s9", "logs", "/usr/bin/journalctl", RequestLimit{}, false},
		{"an envelope grant never counts", func(d *Doc) {
			d.Grants = NewList(Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: NewList("/usr/bin/id")})
		}, "agent-m", "s2", "root", "", RequestLimit{}, false},
		{"another agent's grant", nil, "agent-n", "s2", "root", "", RequestLimit{}, false},
		{"the owner's grant", func(d *Doc) {
			d.Grants = NewList(Grant{Who: "owner", As: "logs", On: "*"})
		}, "owner", "s1", "logs", "", RequestLimit{}, false},
		{"a routine grant counts for its role's account", renameLogsAccount, "agent-m", "s1", "journal", "/usr/bin/journalctl",
			RequestLimit{Max: minutes(30), Command: "/usr/bin/journalctl", Role: true}, true},
		{"a routine grant does not count for its role's name", renameLogsAccount, "agent-m", "s1", "logs", "/usr/bin/journalctl", RequestLimit{}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			if row.edit != nil {
				row.edit(&d)
			}
			got, ok := LimitFor(d, row.agent, row.host, row.account, row.command)
			if ok != row.ok || got != row.want {
				t.Errorf("LimitFor = %+v, %v; want %+v, %v", got, ok, row.want, row.ok)
			}
		})
	}
}

func renameLogsAccount(d *Doc) {
	d.Roles = put(d.Roles, "logs", Role{Account: "journal", Groups: NewList("systemd-journal")})
	d.Hosts = put(d.Hosts, "s1", func() Host {
		h, _ := d.Hosts.Get("s1")
		h.Roles = ents(Entry[Role]{Name: "logs", Value: Role{Account: "journal", Groups: NewList("adm")}})
		return h
	}())
}

func TestRoutineAllowsHoldsAnAskToARoutineOrEnvelopeGrant(t *testing.T) {
	const journalctl, id = "/usr/bin/journalctl", "/usr/bin/id"
	s2RootAccount := func(account string) func(d *Doc) {
		return func(d *Doc) {
			h, _ := d.Hosts.Get("s2")
			h.RootAccount = account
			d.Hosts = put(d.Hosts, "s2", h)
		}
	}
	for _, row := range []struct {
		name                          string
		edit                          func(d *Doc)
		agent, host, account, command string
		ttl                           time.Duration
		want                          error
	}{
		{"a routine grant's command for its ttl", nil, "agent-m", "s1", "logs", journalctl, 30 * time.Minute, nil},
		{"a lifetime over the routine grant's ttl", nil, "agent-m", "s1", "logs", journalctl, 30*time.Minute + time.Second, ErrScope},
		{"a lifetime of 0", nil, "agent-m", "s1", "logs", journalctl, 0, ErrScope},
		{"root with no command, which the approval grant covers and the envelope does not list", nil, "agent-m", "s2", "root", "", time.Minute, ErrScope},
		{"an envelope's command beside an approval grant of root", nil, "agent-m", "s2", "root", id, 10 * time.Minute, nil},
		{"a lifetime over the envelope's ttl", nil, "agent-m", "s2", "root", id, 10*time.Minute + time.Second, ErrScope},
		{"a command that the envelope does not list", nil, "agent-m", "s2", "root", "/bin/sh", time.Minute, ErrScope},
		{"an envelope's command on a host with a root account", s2RootAccount("admin"), "agent-m", "s2", "root", id, time.Minute, ErrScope},
		{"an envelope's command on another account", nil, "agent-m", "s2", "deploy", id, time.Minute, ErrScope},
		{"an envelope's command on a host it does not cover", nil, "agent-m", "s1", "root", id, time.Minute, ErrScope},
		{"another agent's envelope", nil, "agent-n", "s2", "root", id, time.Minute, ErrScope},
		{"a routine grant of a role named root, which is no envelope", func(d *Doc) {
			d.Roles = put(d.Roles, "root", Role{Account: "ops"})
			d.Grants = NewList(Grant{Who: "agent-m", As: "root", On: "s2", TTL: 600})
		}, "agent-m", "s2", "root", "/bin/sh", time.Minute, ErrScope},
		{"a vendor-held CA and a routine grant of a role with sudo", func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Grants = NewList(Grant{Who: "agent-m", As: "deploy", On: "s1"})
		}, "agent-m", "s1", "deploy", "", time.Minute, ErrScope},
		{"a vendor-held CA and a routine grant of more than an hour", func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Grants = NewList(Grant{Who: "agent-m", As: "logs", On: "s1", TTL: MaxVendorRoutineTTL + 1})
		}, "agent-m", "s1", "logs", "", time.Minute, ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			s2RootAccount("")(&d)
			if row.edit != nil {
				row.edit(&d)
			}
			err := RoutineAllows(d, row.agent, row.host, row.account, row.command, row.ttl)
			if !errors.Is(err, row.want) {
				t.Errorf("RoutineAllows = %v; want %v", err, row.want)
			}
		})
	}
}

func TestRoutineCoversAsksRule1WithAnyCommand(t *testing.T) {
	for _, row := range []struct {
		name                 string
		edit                 func(d *Doc)
		agent, host, account string
		want                 bool
	}{
		{"a routine grant that names a command", nil, "agent-m", "s1", "logs", true},
		{"a routine grant on a host with a root account", func(d *Doc) {
			h, _ := d.Hosts.Get("s2")
			h.RootAccount = "admin"
			d.Hosts = put(d.Hosts, "s2", h)
		}, "agent-m", "s2", "logs", true},
		{"an envelope grant of root beside an approval grant of root", nil, "agent-m", "s2", "root", true},
		{"an envelope grant on a host with a root account", func(d *Doc) {
			h, _ := d.Hosts.Get("s2")
			h.RootAccount = "admin"
			d.Hosts = put(d.Hosts, "s2", h)
		}, "agent-m", "s2", "root", false},
		{"an approval grant of the account that hides the routine grant", func(d *Doc) {
			d.Grants = withItem(d.Grants, Grant{Who: "agent-m", As: "logs", On: "tag:web", Approval: "required", Max: 1800})
		}, "agent-m", "s1", "logs", false},
		{"an account that no grant of the agent names", nil, "agent-m", "s1", "deploy", false},
		{"a host that the document lacks", nil, "agent-m", "s9", "logs", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			h, _ := d.Hosts.Get("s2")
			h.RootAccount = ""
			d.Hosts = put(d.Hosts, "s2", h)
			if row.edit != nil {
				row.edit(&d)
			}
			if got := RoutineCovers(d, row.agent, row.host, row.account); got != row.want {
				t.Errorf("RoutineCovers = %v; want %v", got, row.want)
			}
		})
	}
}

func TestDelegateAllowsHoldsACertificateToTheScope(t *testing.T) {
	for _, row := range []struct {
		name    string
		edit    func(x *Delegation)
		id      string
		host    string
		account string
		agent   string
		command string
		ttl     time.Duration
		at      time.Time
		want    error
		covered bool
	}{
		{"a certificate inside the scope", nil, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, now, nil, true},
		{"a delegation that is not there", nil, "other", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"a delegation that has expired", nil, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, time.Unix(1_900_000_000, 0), ErrExpired, false},
		{"a delegation that signs documents only", func(x *Delegation) { x.Scope.Kinds = NewList("policy") }, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"a host that the scope does not cover", nil, "ops", "s9", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"an account that the scope does not name", nil, "ops", "s1", "root", "agent-m", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"an agent that the scope does not name", nil, "ops", "s1", "deploy", "agent-n", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"a lifetime over the scope's max", nil, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour + time.Second, now, ErrScope, true},
		{"a lifetime of 0", nil, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", 0, now, ErrScope, true},
		{"a lifetime over a day when the scope has no max", func(x *Delegation) { x.Scope.MaxTTL = 0 }, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", 25 * time.Hour, now, ErrScope, true},
		{"an agent that the document lacks, when the scope names none", func(x *Delegation) { x.Scope.Agents = List[string]{} }, "ops", "s1", "deploy", "agent-x", "/usr/local/bin/deploy", time.Hour, now, ErrScope, false},
		{"a certificate that would outlive the delegation", nil, "ops", "s1", "deploy", "agent-m", "/usr/local/bin/deploy", time.Hour, time.Unix(1_900_000_000-3599, 0), ErrScope, true},
		{"no command on an account of a role with sudo, when the scope lists none", func(x *Delegation) { x.Scope.Commands = List[string]{} }, "ops", "s1", "deploy", "agent-m", "", time.Hour, now, ErrScope, true},
		{"no command on root, when the scope lists none", func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("root") }, "ops", "s1", "root", "agent-m", "", time.Hour, now, ErrScope, true},
		{"no command on toor, when the scope lists none", func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("toor") }, "ops", "s1", "toor", "agent-m", "", time.Hour, now, ErrScope, true},
		{"no command on a host's root account, when the scope lists none", func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("admin") }, "ops", "s2", "admin", "agent-m", "", time.Hour, now, ErrScope, true},
		{"no command on an account that does not reach root, when the scope lists none", func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("logs") }, "ops", "s1", "logs", "agent-m", "", time.Hour, now, nil, true},
		{"a command that the scope does not list", nil, "ops", "s1", "deploy", "agent-m", "/bin/sh", time.Hour, now, ErrScope, true},
		{"any agent and any command when the scope lists none", func(x *Delegation) { x.Scope.Agents, x.Scope.Commands = List[string]{}, List[string]{} }, "ops", "s1", "deploy", "agent-n", "/bin/sh", time.Hour, now, nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			if row.edit != nil {
				delegationWith(row.edit)(&d)
			}
			err := DelegateAllows(d, row.id, row.agent, row.host, row.account, row.command, row.ttl, row.at)
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Errorf("DelegateAllows = %v; want %v", err, row.want)
			}
			if err := DelegateCovers(d, row.id, row.agent, row.host, row.account, row.at); (err == nil) != row.covered {
				t.Errorf("DelegateCovers = %v; want covered %t", err, row.covered)
			}
		})
	}
}

func TestDelegateAllowsCountsAnAccountInARootGroupAsReachingRoot(t *testing.T) {
	d := baseDoc()
	d.Hosts = put(d.Hosts, "s1", func() Host {
		h, _ := d.Hosts.Get("s1")
		h.Roles = ents(Entry[Role]{Name: "logs", Value: Role{Account: "logs", Groups: NewList("docker")}})
		return h
	}())
	delegationWith(func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("logs") })(&d)
	if err := DelegateAllows(d, "ops", "agent-m", "s1", "logs", "", time.Hour, now); !errors.Is(err, ErrScope) {
		t.Errorf("DelegateAllows of logs in docker with no command = %v; want %v", err, ErrScope)
	}
}

func TestDelegateAllowsReadsTheRoleThatTheHostHas(t *testing.T) {
	d := baseDoc()
	d.Hosts = put(d.Hosts, "s1", func() Host {
		h, _ := d.Hosts.Get("s1")
		h.Roles = ents(Entry[Role]{Name: "deploy", Value: Role{Account: "deploy"}})
		return h
	}())
	delegationWith(func(x *Delegation) { x.Scope.Commands = List[string]{} })(&d)
	for host, want := range map[string]error{"s1": nil, "s2": ErrScope} {
		err := DelegateAllows(d, "ops", "agent-m", host, "deploy", "", time.Hour, now)
		if !errors.Is(err, want) {
			t.Errorf("on %s DelegateAllows = %v; want %v", host, err, want)
		}
	}
}

func TestDelegateAllowsFollowsRunAsChainsToRoot(t *testing.T) {
	d := baseDoc()
	d.Roles = put(d.Roles, "a-first", Role{Account: "afirst", SudoAs: ents(Entry[List[string]]{Name: "zsecond", Value: NewList("/usr/bin/id")})})
	d.Roles = put(d.Roles, "z-second", Role{Account: "zsecond", SudoAs: ents(Entry[List[string]]{Name: "deploy", Value: NewList("/usr/bin/id")})})
	delegationWith(func(x *Delegation) {
		x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("afirst", "zsecond")
	})(&d)
	for _, account := range []string{"zsecond", "afirst"} {
		err := DelegateAllows(d, "ops", "agent-m", "s1", account, "", time.Hour, now)
		if !errors.Is(err, ErrScope) {
			t.Errorf("a certificate for %s with no command: DelegateAllows = %v; want ErrScope", account, err)
		}
	}
}

func TestDelegateAllowsHoldsTheOwnersAccountOnAHostWithARootAccount(t *testing.T) {
	d := baseDoc()
	delegationWith(func(x *Delegation) { x.Scope.Commands, x.Scope.Accounts = List[string]{}, NewList("aaraj") })(&d)
	for host, want := range map[string]error{"s2": ErrScope, "s1": nil} {
		err := DelegateAllows(d, "ops", "agent-m", host, "aaraj", "", time.Hour, now)
		if !errors.Is(err, want) {
			t.Errorf("on %s DelegateAllows = %v; want %v", host, err, want)
		}
	}
}

func TestRolesOnGivesAHostItsOwnVersionOfARoleWhole(t *testing.T) {
	d := baseDoc()
	d.Hosts = put(d.Hosts, "s2", func() Host {
		h, _ := d.Hosts.Get("s2")
		h.Roles = ents(Entry[Role]{Name: "deploy", Value: Role{Account: "deploy"}})
		return h
	}())
	for host, want := range map[string][]string{
		"s1": {"deploy:0:1", "logs:1:0"},
		"s2": {"deploy:0:0", "logs:1:0"},
	} {
		h, _ := d.Hosts.Get(host)
		var got []string
		for r := range d.RolesOn(h) {
			got = append(got, fmt.Sprintf("%s:%d:%d", r.Name, r.Value.Groups.Len(), r.Value.Sudo.Len()))
		}
		if !slices.Equal(got, want) {
			t.Errorf("RolesOn(%s) = %v; want %v", host, got, want)
		}
	}
}

func TestOwnerLoginsAreOnePrincipalSetOverTheHostsAGrantCovers(t *testing.T) {
	owner := func(as, on string) Grant { return Grant{Who: "owner", As: as, On: on} }
	for _, row := range []struct {
		name   string
		grants []Grant
		want   []string
	}{
		{"* covers every host", []Grant{owner("deploy", "*")}, []string{"deploy@s1", "deploy@s2"}},
		{"a name covers that host only", []Grant{owner("deploy", "s2")}, []string{"deploy@s2"}},
		{"a tag covers the hosts that carry it", []Grant{owner("deploy", "tag:db")}, []string{"deploy@s2"}},
		{"root is left out on a host with a root account, and the root account stays", []Grant{owner("root", "*"), owner("admin", "*")},
			[]string{"admin@s1", "admin@s2", "root@s1"}},
		{"2 grants of the same principal give it once", []Grant{owner("deploy", "*"), owner("deploy", "tag:web"), owner("deploy", "s1")},
			[]string{"deploy@s1", "deploy@s2"}},
		{"an agent's grants give nothing", []Grant{
			{Who: "agent-m", As: "logs", On: "*", TTL: 1800, Command: "/usr/bin/journalctl"},
			{Who: "agent-m", As: "deploy", On: "s1", Approval: "required", Max: 600},
		}, nil},
		{"the result is sorted bytewise, whatever the order of the grants and hosts", []Grant{owner("logs", "*"), owner("deploy", "s2"), owner("deploy", "s1")},
			[]string{"deploy@s1", "deploy@s2", "logs@s1", "logs@s2"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			d.Grants = NewList(row.grants...)
			if got := OwnerLogins(parsed(t, d, []int{1, 2}, []int{1, 2}).Doc()); !slices.Equal(got, row.want) {
				t.Errorf("OwnerLogins = %q; want %q", got, row.want)
			}
		})
	}
}

func TestGrantKindTestsTheKindsInOrder(t *testing.T) {
	for _, row := range []struct {
		name  string
		grant Grant
		want  GrantKind
	}{
		{"owner", Grant{Who: OwnerWho, As: "deploy", On: "*"}, OwnerGrant},
		{"owner with an approval", Grant{Who: OwnerWho, Approval: "required"}, OwnerGrant},
		{"approval", Grant{Who: "agent-m", Approval: "required", Max: 1800}, ApprovalGrant},
		{"envelope", Grant{Who: "agent-m", Envelope: true}, EnvelopeGrant},
		{"routine", Grant{Who: "agent-m", As: "logs"}, RoutineGrant},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := row.grant.Kind(); got != row.want {
				t.Errorf("Kind = %v; want %v", got, row.want)
			}
		})
	}
}
