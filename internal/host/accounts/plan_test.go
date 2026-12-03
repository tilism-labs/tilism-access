package accounts

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// TestMain makes the test user stand in for root and points TMPDIR at a place rootowned accepts, since the fake changes
// files through the same checks.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// planned is plan's steps in the order that Apply runs them: what takes access away, then what may give it.
func planned(w Want, c Current) ([]Step, []error) {
	take, give, refused := plan(w, c)
	return slices.Concat(take, give), refused
}

func roleOf(account string, groups, sudo []string, sudoAs map[string][]string) bundle.AccessRole {
	r := bundle.AccessRole{Account: account, Groups: bundle.NewList(groups...), Sudo: bundle.NewList(sudo...)}
	var as []bundle.Entry[bundle.List[string]]
	for user, cmds := range sudoAs {
		as = append(as, bundle.Entry[bundle.List[string]]{Name: user, Value: bundle.NewList(cmds...)})
	}
	r.SudoAs, _ = bundle.NewEntries(as...)
	return r
}

func grantsOf(t *testing.T, root string, roles map[string]bundle.AccessRole) bundle.Grants {
	t.Helper()
	var es []bundle.Entry[bundle.AccessRole]
	for name, r := range roles {
		es = append(es, bundle.Entry[bundle.AccessRole]{Name: name, Value: r})
	}
	entries, err := bundle.NewEntries(es...)
	if err != nil {
		t.Fatal(err)
	}
	return bundle.Grants{Roles: entries, RootAccount: root}
}

func TestNewWantMergesRolesOfOneAccount(t *testing.T) {
	g := grantsOf(t, "", map[string]bundle.AccessRole{
		"web":  roleOf("deploy", []string{"www"}, []string{"/usr/bin/systemctl reload nginx"}, nil),
		"jobs": roleOf("deploy", []string{"www", "jobs"}, nil, map[string][]string{"app": {"/usr/bin/app status"}}),
	})
	w, err := NewWant(g, rootgroups.Linux)
	if err != nil {
		t.Fatal(err)
	}
	want := Access{Groups: []string{"www", "jobs"}, Sudo: []string{"/usr/bin/systemctl reload nginx"}, SudoAs: map[string][]string{"app": {"/usr/bin/app status"}}}
	if len(w.Accounts) != 1 || !slices.Equal(w.Accounts["deploy"].Groups, want.Groups) || !slices.Equal(w.Accounts["deploy"].Sudo, want.Sudo) ||
		!slices.Equal(w.Accounts["deploy"].SudoAs["app"], want.SudoAs["app"]) {
		t.Errorf("Accounts = %+v; want deploy to be %+v", w.Accounts, want)
	}
}

func TestNewWantRefusesAFamilyWithNoRootGroupList(t *testing.T) {
	if _, err := NewWant(bundle.Grants{}, rootgroups.Family("openbsd")); !errors.Is(err, ErrFamily) {
		t.Errorf("NewWant on openbsd = %v; want ErrFamily", err)
	}
}

func TestWantAddsWhatThePreviousWantLacksAndNothingElse(t *testing.T) {
	deploy := func(groups, sudo []string, sudoAs map[string][]string) map[string]bundle.AccessRole {
		return map[string]bundle.AccessRole{"deploy": roleOf("deploy", groups, sudo, sudoAs)}
	}
	base := deploy([]string{"www", "jobs"}, []string{"/usr/bin/id", "/usr/bin/true"}, map[string][]string{"app": {"/usr/bin/app status"}})
	for _, c := range []struct {
		name       string
		prev, next map[string]bundle.AccessRole
		prevRoot   string
		nextRoot   string
		want       bool
	}{
		{"the same grants", base, base, "", "", false},
		{"a new account", base, map[string]bundle.AccessRole{"deploy": base["deploy"], "web": roleOf("web", nil, nil, nil)}, "", "", true},
		{"a new group", base, deploy([]string{"www", "jobs", "ops"}, []string{"/usr/bin/id", "/usr/bin/true"}, map[string][]string{"app": {"/usr/bin/app status"}}), "", "", true},
		{"a new sudo command", base, deploy([]string{"www", "jobs"}, []string{"/usr/bin/id", "/usr/bin/true", "/usr/bin/ls"}, map[string][]string{"app": {"/usr/bin/app status"}}), "", "", true},
		{"a new sudo_as command", base, deploy([]string{"www", "jobs"}, []string{"/usr/bin/id", "/usr/bin/true"}, map[string][]string{"app": {"/usr/bin/app status", "/usr/bin/app stop"}}), "", "", true},
		{"a sudo_as command of a new run-as user", base, deploy([]string{"www", "jobs"}, []string{"/usr/bin/id", "/usr/bin/true"}, map[string][]string{"app": {"/usr/bin/app status"}, "db": {"/usr/bin/app status"}}), "", "", true},
		{"a root account where there was none", base, base, "", "ops", true},
		{"another root account", base, base, "ops", "admin", true},
		{"a root account removed", base, base, "ops", "", false},
		{"a sudo command moved to another role of the same account", map[string]bundle.AccessRole{
			"a": roleOf("deploy", nil, []string{"/usr/bin/id"}, nil), "b": roleOf("deploy", nil, []string{"/usr/bin/true"}, nil),
		}, map[string]bundle.AccessRole{
			"a": roleOf("deploy", nil, []string{"/usr/bin/true"}, nil), "b": roleOf("deploy", nil, []string{"/usr/bin/id"}, nil),
		}, "", "", false},
		{"removes a sudo command and a group", base, deploy([]string{"www"}, []string{"/usr/bin/id"}, map[string][]string{"app": {"/usr/bin/app status"}}), "", "", false},
		{"an account removed", base, map[string]bundle.AccessRole{}, "", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			prev, err := NewWant(grantsOf(t, c.prevRoot, c.prev), rootgroups.Linux)
			if err != nil {
				t.Fatal(err)
			}
			next, err := NewWant(grantsOf(t, c.nextRoot, c.next), rootgroups.Linux)
			if err != nil {
				t.Fatal(err)
			}
			if got := next.Adds(prev); got != c.want {
				t.Errorf("Adds = %v; want %v", got, c.want)
			}
		})
	}
}

func TestSudoersRendersTheExactCommandsAndAllowsNoArgumentsForABareCommand(t *testing.T) {
	for _, row := range []struct {
		name string
		a    Access
		want string
	}{
		{"a command with arguments is written as it is, to run in / with the drop-in's PATH", Access{Sudo: []string{"/usr/bin/systemctl reload nginx"}},
			"# managed by tlmaccess-apply\nDefaults!/usr/bin/systemctl secure_path=\"/usr/bin:/bin\"\nweb ALL=(root) CWD=/ NOPASSWD: /usr/bin/systemctl reload nginx\n"},
		{"a command with none gets the empty argument that pins it, and each its own CWD=/", Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}},
			"# managed by tlmaccess-apply\nDefaults!/usr/bin/df, /usr/bin/uptime secure_path=\"/usr/bin:/bin\"\nweb ALL=(root) CWD=/ NOPASSWD: /usr/bin/uptime \"\", CWD=/ NOPASSWD: /usr/bin/df -h\n"},
		{"run-as users come in name order after root, and every program of each is on the 1 Defaults line", Access{Sudo: []string{"/bin/true"}, SudoAs: map[string][]string{"zed": {"/bin/z"}, "app": {"/bin/a x"}}},
			"# managed by tlmaccess-apply\nDefaults!/bin/a, /bin/true, /bin/z secure_path=\"/usr/bin:/bin\"\nweb ALL=(root) CWD=/ NOPASSWD: /bin/true \"\"\nweb ALL=(app) CWD=/ NOPASSWD: /bin/a x\nweb ALL=(zed) CWD=/ NOPASSWD: /bin/z \"\"\n"},
		{"an account with groups only has no drop-in", Access{Groups: []string{"www"}}, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := row.a.sudoers("web", "/usr/bin:/bin"); got != row.want {
				t.Errorf("sudoers = %q; want %q", got, row.want)
			}
		})
	}
	if got, want := rootSudoers("rt"), "# managed by tlmaccess-apply\nDefaults:rt !requiretty\nrt ALL=(ALL) NOPASSWD: ALL\n"; got != want {
		t.Errorf("rootSudoers = %q; want %q", got, want)
	}
}

func pair(account, group string) rootgroups.Pair {
	return rootgroups.Pair{Account: account, Group: group}
}

func linuxWant(accounts map[string]Access, root string) Want {
	return Want{Family: rootgroups.Linux, Accounts: accounts, RootAccount: root}
}

func TestPlanRefusals(t *testing.T) {
	deploy := map[string]Access{"deploy": {Groups: []string{"docker"}}}
	present := map[string]Account{"deploy": {UID: "1001", Locked: true}}
	groups := map[string]bool{"docker": true}
	rt := func(a Account) Current { return Current{Accounts: map[string]Account{"rt": a}} }
	for _, row := range []struct {
		name string
		w    Want
		c    Current
		want error
	}{
		{"a newly granted root-reaching group", linuxWant(deploy, ""), Current{Accounts: present, Groups: groups}, ErrRootGroup},
		{"the same pair when it is already applied", linuxWant(deploy, ""), Current{Record: Record{Applied: []rootgroups.Pair{pair("deploy", "docker")}}, Accounts: present, Groups: groups}, nil},
		{"a group that has the gid of a root-reaching one", linuxWant(map[string]Access{"deploy": {Groups: []string{"ops"}}}, ""), Current{Accounts: present, Groups: map[string]bool{"ops": true}, Aliases: map[string]string{"ops": "docker"}}, ErrRootGroup},
		{"a group whose gid could not be compared with the listed ones", linuxWant(map[string]Access{"deploy": {Groups: []string{"ops"}}}, ""), Current{Accounts: present, Groups: map[string]bool{"ops": true}, AliasGap: nss.ErrRead}, ErrRootGroup},
		{"a group the host does not have", linuxWant(map[string]Access{"deploy": {Groups: []string{"www"}}}, ""), Current{Accounts: present, Groups: map[string]bool{}}, ErrNoGroup},
		{"a new account whose home is there", linuxWant(map[string]Access{"deploy": {}}, ""), Current{HomeTaken: map[string]bool{"deploy": true}}, ErrHomeExists},
		{"an existing account whose home is there", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: present, HomeTaken: map[string]bool{"deploy": true}}, nil},
		{"an existing account with uid 0", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: map[string]Account{"deploy": {UID: "0"}}}, ErrRootAlias},
		{"an existing role account that has a password", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: map[string]Account{"deploy": {UID: "1001"}}}, ErrOwnLogin},
		{"an existing role account that has a key file", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: map[string]Account{"deploy": {UID: "1001", Locked: true, WayIn: "/home/deploy/.ssh/authorized_keys"}}}, ErrOwnLogin},
		{"an existing role account that a daemon runs as", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: map[string]Account{"deploy": {UID: "33", Locked: true, Service: true}}}, ErrServiceAccount},
		{"an account whose drop-in file is somebody else's", linuxWant(map[string]Access{"deploy": {Sudo: []string{"/bin/true"}}}, ""), Current{Accounts: present, Foreign: map[string]bool{"deploy": true}}, ErrForeignDropIn},
		{"an existing account that could not be inspected", linuxWant(map[string]Access{"deploy": {}}, ""), Current{Accounts: map[string]Account{"deploy": {Unread: errors.New("no line"), LockUnread: true}}}, ErrUninspected},
		{"an existing root account that is locked and has no key", linuxWant(nil, "rt"), rt(Account{UID: "1002", Locked: true}), nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, refused := planned(row.w, row.c); !errors.Is(errors.Join(refused...), row.want) {
				t.Errorf("Plan refused %v; want %v", refused, row.want)
			}
		})
	}
}

// A refusal has 1 of 3 kinds: a login refusal takes all of tilism's access from the account, an inspection refusal only
// what the document dropped, and a grant refusal only the refused membership.
func TestPlanTreatsARefusalByItsKind(t *testing.T) {
	uptime := Access{Groups: []string{"www"}, Sudo: []string{"/usr/bin/uptime"}}
	outage := errors.New("sshd -T: configuration error")
	for _, row := range []struct {
		name    string
		w       Want
		c       Current
		want    []Step
		refused []error
	}{
		{"a login refusal takes the drop-in and every membership of ours, though the document lists them",
			linuxWant(map[string]Access{"deploy": uptime}, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("deploy", "www")}},
				Accounts: map[string]Account{"deploy": {UID: "1001", Groups: []string{"deploy", "www"}}},
				Groups:   map[string]bool{"www": true},
				Sudoers:  map[string]string{"deploy": uptime.sudoers("deploy", "")},
			},
			[]Step{{Kind: RemoveSudoers, Account: "deploy"}, {Kind: RemoveFromGroup, Account: "deploy", Group: "www"}},
			[]error{ErrOwnLogin}},
		{"accounts whose groups could not be read keep what the document lists, the root account's drop-in included, and lose the memberships of ours that it dropped",
			linuxWant(map[string]Access{"blind": uptime}, "rt"),
			Current{
				Record: Record{Ours: []rootgroups.Pair{pair("blind", "www"), pair("blind", "old"), pair("rt", "old")}},
				Accounts: map[string]Account{
					"blind": {UID: "1001", Locked: true, Unread: outage, GroupsUnread: true},
					"rt":    {UID: "1002", Locked: true, Unread: outage, GroupsUnread: true},
				},
				Groups:  map[string]bool{"www": true},
				Sudoers: map[string]string{"blind": uptime.sudoers("blind", ""), "rt": rootSudoers("rt")},
			},
			[]Step{{Kind: RemoveFromGroup, Account: "blind", Group: "old"}, {Kind: RemoveFromGroup, Account: "rt", Group: "old"}},
			[]error{ErrUninspected, ErrUninspected}},
		{"a root account whose passwd entry could not be read, so its lock is not known, keeps its drop-in",
			linuxWant(nil, "rt"),
			Current{
				Accounts: map[string]Account{"rt": {LockUnread: true, Unread: outage}},
				Sudoers:  map[string]string{"rt": rootSudoers("rt")},
			},
			nil,
			[]error{ErrUninspected}},
		{"an inspection refusal keeps the root account's drop-in and a listed membership, takes the dropped one, and widens nothing",
			linuxWant(map[string]Access{"web": {Groups: []string{"www", "extra"}, Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}}, "fresh": {}}, "rt"),
			Current{
				Record: Record{Ours: []rootgroups.Pair{pair("web", "old"), pair("web", "www")}},
				Accounts: map[string]Account{
					"rt":  {UID: "1002", Locked: true, Unread: outage, Groups: []string{"rt"}},
					"web": {UID: "1001", Locked: true, Unread: outage, Groups: []string{"web", "old", "www"}},
				},
				Groups:    map[string]bool{"www": true, "extra": true},
				HomeTaken: map[string]bool{"fresh": true},
				Sudoers:   map[string]string{"rt": rootSudoers("rt"), "web": uptime.sudoers("web", "")},
			},
			[]Step{{Kind: RemoveFromGroup, Account: "web", Group: "old"}},
			[]error{ErrHomeExists, ErrUninspected, ErrUninspected}},
		{"an inspection refusal still takes a drop-in that the document dropped",
			linuxWant(map[string]Access{"web": {Groups: []string{"www"}}}, ""),
			Current{
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Unread: outage, Groups: []string{"web"}}},
				Groups:   map[string]bool{"www": true},
				Sudoers:  map[string]string{"web": uptime.sudoers("web", "")},
			},
			[]Step{{Kind: RemoveSudoers, Account: "web"}},
			[]error{ErrUninspected}},
		{"an inspection refusal cuts the drop-in to the commands that it has and the document still wants, before anything else",
			linuxWant(map[string]Access{"web": {Sudo: []string{"/usr/bin/uptime", "/usr/bin/free"}}}, ""),
			Current{
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Unread: outage, Groups: []string{"web"}}},
				Sudoers:  map[string]string{"web": Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}}.sudoers("web", "")},
			},
			[]Step{{Kind: WriteSudoers, Account: "web", Content: Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", "")}},
			[]error{ErrUninspected}},
		{"a missing account whose home is there loses the drop-in that a deleted account left",
			linuxWant(map[string]Access{"ghost": uptime}, ""),
			Current{
				Groups:    map[string]bool{"www": true},
				HomeTaken: map[string]bool{"ghost": true},
				Sudoers:   map[string]string{"ghost": uptime.sudoers("ghost", "")},
			},
			[]Step{{Kind: RemoveSudoers, Account: "ghost"}},
			[]error{ErrHomeExists}},
		{"an account that only the record names and that could not be read loses the memberships of ours",
			linuxWant(nil, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("gone", "old")}},
				Accounts: map[string]Account{"gone": {Unread: outage, GroupsUnread: true}},
			},
			[]Step{{Kind: RemoveFromGroup, Account: "gone", Group: "old"}},
			[]error{ErrUninspected}},
		{"a grant refusal skips that membership, and the rest of the account goes to the document",
			linuxWant(map[string]Access{"web": {Groups: []string{"docker", "www"}, Sudo: []string{"/usr/bin/uptime"}}}, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "old")}},
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web", "old"}}},
				Groups:   map[string]bool{"docker": true, "www": true},
				Sudoers:  map[string]string{"web": "stale"},
			},
			[]Step{
				{Kind: RemoveFromGroup, Account: "web", Group: "old"},
				{Kind: WriteSudoers, Account: "web", Content: Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", "")},
				{Kind: AddToGroup, Account: "web", Group: "www"},
			},
			[]error{ErrRootGroup}},
		{"a grant refusal of a replaceable command leaves it out of the drop-in, as root and as every run-as user, and the rest installs",
			linuxWant(map[string]Access{"web": {Sudo: []string{"/usr/bin/uptime", "/opt/app/run"}, SudoAs: map[string][]string{"app": {"/opt/app/run"}}}}, ""),
			Current{
				Accounts:    map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web"}}},
				Sudoers:     map[string]string{"web": "stale"},
				Replaceable: map[string]map[string]string{"web": {"/opt/app/run": "/opt/app is world-writable"}},
			},
			[]Step{{Kind: WriteSudoers, Account: "web", Content: Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", "")}},
			[]error{ErrReplaceableCommand}},
		{"an inspection refusal also takes a replaceable command out of the drop-in that the host has",
			linuxWant(map[string]Access{"web": {Sudo: []string{"/usr/bin/uptime", "/opt/app/run"}}}, ""),
			Current{
				Accounts:    map[string]Account{"web": {UID: "1001", Locked: true, Unread: outage, Groups: []string{"web"}}},
				Sudoers:     map[string]string{"web": Access{Sudo: []string{"/usr/bin/uptime", "/opt/app/run"}}.sudoers("web", "")},
				Replaceable: map[string]map[string]string{"web": {"/opt/app/run": "/opt/app is world-writable"}},
			},
			[]Step{{Kind: WriteSudoers, Account: "web", Content: Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", "")}},
			[]error{ErrReplaceableCommand, ErrUninspected}},
		{"a sudo too old for the drop-in leaves out every command with 1 refusal for the account, whose drop-in goes, and the root account keeps its own",
			linuxWant(map[string]Access{"web": {Sudo: []string{"/usr/bin/uptime"}, SudoAs: map[string][]string{"app": {"/opt/app/run"}}}}, "rt"),
			Current{
				Accounts:    map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web"}}, "rt": {UID: "1002", Locked: true, Groups: []string{"rt"}}},
				Sudoers:     map[string]string{"web": "# managed by tlmaccess-apply\nweb ALL=(root) NOPASSWD: /usr/bin/uptime \"\"\n", "rt": rootSudoers("rt")},
				Replaceable: map[string]map[string]string{"web": {"/opt/app/run": "/opt/app is world-writable"}},
				OldSudo:     `this host's visudo ("visudo version 1.9.2") refuses`,
			},
			[]Step{{Kind: RemoveSudoers, Account: "web"}},
			[]error{ErrOldSudo}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, refused := planned(row.w, row.c)
			if !slices.Equal(got, row.want) || len(refused) != len(row.refused) {
				t.Fatalf("plan = %v, refused %v; want %v, refused %v", got, refused, row.want, row.refused)
			}
			for i, err := range refused {
				if !errors.Is(err, row.refused[i]) {
					t.Errorf("refusal %d is %v; want %v", i, err, row.refused[i])
				}
			}
		})
	}
}

func TestPlanTreatsAnAccountByTheStrongestKindOfItsRefusals(t *testing.T) {
	web := Access{Groups: []string{"www", "docker", "logs"}, Sudo: []string{"/usr/bin/uptime"}}
	outage := errors.New("sshd -T: configuration error")
	revoked := []Step{{Kind: RemoveSudoers, Account: "web"}, {Kind: RemoveFromGroup, Account: "web", Group: "www"}}
	for _, row := range []struct {
		name string
		have Account
		want []Step
	}{
		{"a usable password and a failure of the host", Account{UID: "1001", Unread: outage}, revoked},
		{"uid 0 and a failure of the host", Account{UID: "0", Locked: true, Unread: outage}, revoked},
		{"a service account and a failure of the host", Account{UID: "33", Locked: true, Service: true, Unread: outage}, revoked},
		{"a way in that was found and a failure of the host", Account{UID: "1001", Locked: true, WayIn: "sshd sets authorizedkeyscommand", Unread: outage}, revoked},
		{"a way in that could not be ruled out and a failure of the host", Account{UID: "1001", Locked: true, WayInUnread: outage, Unread: outage}, revoked},
		{"a failure of the host and a refused grant, which add nothing", Account{UID: "1001", Locked: true, Unread: outage}, nil},
		{"a failure that leaves the password not known to be locked", Account{UID: "1001", LockUnread: true, Unread: outage}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			have := row.have
			have.Groups = []string{"web", "www", "docker"}
			c := Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "www")}},
				Accounts: map[string]Account{"web": have},
				Groups:   map[string]bool{"www": true, "docker": true, "logs": true},
				Sudoers:  map[string]string{"web": web.sudoers("web", "")},
			}
			if got, _ := planned(linuxWant(map[string]Access{"web": web}, ""), c); !slices.Equal(got, row.want) {
				t.Errorf("plan = %v; want %v", got, row.want)
			}
		})
	}
}

func TestNarrowedSudoersHoldsOnlyWhatTheDropInHasAndTheDocumentWants(t *testing.T) {
	both := Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}, SudoAs: map[string][]string{"app": {"/bin/a x", "/bin/b"}}}
	for _, row := range []struct {
		name    string
		account string
		want    Access
		current string
		result  string
	}{
		{"a drop-in that matches the document", "web", both, both.sudoers("web", ""), both.sudoers("web", "")},
		{"a command that the document dropped", "web", Access{Sudo: []string{"/usr/bin/uptime"}, SudoAs: both.SudoAs}, both.sudoers("web", ""),
			Access{Sudo: []string{"/usr/bin/uptime"}, SudoAs: both.SudoAs}.sudoers("web", "")},
		{"a command that the drop-in lacks", "web", both, Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", ""), Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", "")},
		{"a command that moved to another run-as user", "web", Access{SudoAs: map[string][]string{"app": {"/usr/bin/uptime"}}}, Access{Sudo: []string{"/usr/bin/uptime"}}.sudoers("web", ""), ""},
		{"no command left", "web", Access{Sudo: []string{"/usr/bin/free"}}, both.sudoers("web", ""), ""},
		{"a line that sudoers did not render, which holds nothing", "web", both, sudoersHeader + "web ALL=(ALL) CWD=/ NOPASSWD: /usr/bin/uptime, CWD=/ NOPASSWD: ALL\n", ""},
		{"the root account's drop-in as the document renders it", "rt", Access{}, rootSudoers("rt"), rootSudoers("rt")},
		{"a drop-in of the root account that is any other text", "rt", Access{}, sudoersHeader + "rt ALL=(ALL) NOPASSWD: /bin/true\n", ""},
		{"a negation behind a tag, which sudoers reads after the command that it allows", "web", Access{Sudo: []string{"/bin/a x"}}, sudoersHeader + "web ALL=(root) CWD=/ NOPASSWD: /bin/a x, PASSWD: !/bin/a x\n", ""},
		{"a line that sudoers rendered with a stray line after it", "web", Access{Sudo: []string{"/bin/a x"}}, sudoersHeader + "web ALL=(root) CWD=/ NOPASSWD: /bin/a x\nDefaults !requiretty\n", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := linuxWant(map[string]Access{"web": row.want}, "rt")
			if got := w.narrowedSudoers(row.account, row.current, ""); got != row.result {
				t.Errorf("narrowedSudoers = %q; want %q", got, row.result)
			}
		})
	}
}

func TestSeedsTakeInAnAccountInAGroupThatHasTheGidOfAListedOneOrMay(t *testing.T) {
	w := linuxWant(map[string]Access{"a": {Groups: []string{"docker"}}, "b": {Groups: []string{"ops"}}, "c": {Groups: []string{"www"}}}, "")
	for _, row := range []struct {
		name string
		c    Current
		want []string
	}{
		{"the list alone", Current{}, []string{"a"}},
		{"a group with the gid of a listed one", Current{Aliases: map[string]string{"ops": "docker"}}, []string{"a", "b"}},
		{"gids that could not be compared", Current{AliasGap: nss.ErrRead}, []string{"a", "b", "c"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got []string
			for _, s := range row.c.Seeds(w) {
				got = append(got, s.Account)
			}
			if !slices.Equal(got, row.want) {
				t.Errorf("Seeds = %v; want %v", got, row.want)
			}
		})
	}
}

func TestPlanOrdersWhatTakesAccessAwayFirstAndChangesOnlyWhatDiffers(t *testing.T) {
	web := Access{Groups: []string{"www"}, Sudo: []string{"/usr/bin/uptime"}}
	webSudoers := web.sudoers("web", "")
	for _, row := range []struct {
		name string
		w    Want
		c    Current
		want []Step
	}{
		{"a new account, its group and its drop-in come in that order",
			linuxWant(map[string]Access{"web": web}, ""),
			Current{Groups: map[string]bool{"www": true}},
			[]Step{{Kind: CreateAccount, Account: "web"}, {Kind: AddToGroup, Account: "web", Group: "www"}, {Kind: WriteSudoers, Account: "web", Content: webSudoers}}},
		{"a host that already matches needs nothing",
			linuxWant(map[string]Access{"web": web}, ""),
			Current{Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web", "www"}}}, Groups: map[string]bool{"www": true}, Sudoers: map[string]string{"web": webSudoers}},
			nil},
		{"the stale drop-ins go first, then a dropped membership of ours, before anything is added, and a membership the account had stays",
			linuxWant(map[string]Access{"web": {Groups: []string{"www", "logs"}}}, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "old"), pair("web", "www")}},
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web", "old", "www", "hand"}}},
				Groups:   map[string]bool{"www": true, "logs": true},
				Sudoers:  map[string]string{"web": webSudoers, "gone": "x"},
			},
			[]Step{{Kind: RemoveSudoers, Account: "web"}, {Kind: RemoveSudoers, Account: "gone"}, {Kind: RemoveFromGroup, Account: "web", Group: "old"}, {Kind: AddToGroup, Account: "web", Group: "logs"}}},
		{"a Want that lists nothing, which a rolled-back host brings its accounts to, takes the root account's drop-in, every other drop-in of apply's and our memberships, leaves a foreign file alone, and gives nothing",
			linuxWant(nil, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "www")}},
				Accounts: map[string]Account{"rt": {UID: "1002", Locked: true, Groups: []string{"rt"}}, "web": {UID: "1001", Locked: true, Groups: []string{"web", "www"}}},
				Groups:   map[string]bool{"www": true},
				Sudoers:  map[string]string{"rt": rootSudoers("rt"), "web": webSudoers},
				Foreign:  map[string]bool{"other": true},
			},
			[]Step{{Kind: RemoveSudoers, Account: "rt"}, {Kind: RemoveSudoers, Account: "web"}, {Kind: RemoveFromGroup, Account: "web", Group: "www"}}},
		{"a changed drop-in of an account that exists is written before any account is made",
			linuxWant(map[string]Access{"web": web, "api": {}}, ""),
			Current{Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"www"}}}, Groups: map[string]bool{"www": true}, Sudoers: map[string]string{"web": "old"}},
			[]Step{{Kind: WriteSudoers, Account: "web", Content: webSudoers}, {Kind: CreateAccount, Account: "api"}}},
		{"a drop-in that only loses a command is cut with the takeaways, ahead of a dropped membership",
			linuxWant(map[string]Access{"web": web}, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "old"), pair("web", "www")}},
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web", "old", "www"}}},
				Groups:   map[string]bool{"www": true},
				Sudoers:  map[string]string{"web": Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}}.sudoers("web", "")},
			},
			[]Step{{Kind: WriteSudoers, Account: "web", Content: webSudoers}, {Kind: RemoveFromGroup, Account: "web", Group: "old"}}},
		{"a drop-in that swaps a command is still rewritten with the gives",
			linuxWant(map[string]Access{"web": {Groups: []string{"www"}, Sudo: []string{"/usr/bin/uptime", "/usr/bin/free"}}}, ""),
			Current{
				Record:   Record{Ours: []rootgroups.Pair{pair("web", "old"), pair("web", "www")}},
				Accounts: map[string]Account{"web": {UID: "1001", Locked: true, Groups: []string{"web", "old", "www"}}},
				Groups:   map[string]bool{"www": true},
				Sudoers:  map[string]string{"web": Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/df -h"}}.sudoers("web", "")},
			},
			[]Step{{Kind: RemoveFromGroup, Account: "web", Group: "old"}, {Kind: WriteSudoers, Account: "web", Content: Access{Sudo: []string{"/usr/bin/uptime", "/usr/bin/free"}}.sudoers("web", "")}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, refused := planned(row.w, row.c)
			if len(refused) > 0 || !slices.Equal(got, row.want) {
				t.Errorf("Plan = %v, refused %v; want %v", got, refused, row.want)
			}
		})
	}
}
