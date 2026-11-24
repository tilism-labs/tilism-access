package accounts

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func TestTakeawaysRunPastAFailedTakeawayOrAFailedWriteAndTheGrantsStayUnrun(t *testing.T) {
	removal := func(group string) Step { return Step{Kind: RemoveFromGroup, Account: "web", Group: group} }
	for _, row := range []struct {
		name       string
		failOld    bool
		before     func(Step) error
		wantRan    []Step
		wantLogged []string
	}{
		{"a removal that fails", true, nil, []Step{removal("older")}, []string{`"gpasswd" "-d" "web" "older"`}},
		{"the caller cannot write any step down", false, func(Step) error { return errors.New("disk full") },
			[]Step{removal("old"), removal("older")}, []string{`"gpasswd" "-d" "web" "old"`, `"gpasswd" "-d" "web" "older"`}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("gpasswd", "useradd")
			answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
				"getent passwd web": "web:x:1001:1001::/home/web:/bin/bash\n", "id -nG web": "web old older\n", sshdFor("web"): sshdSays(".ssh/authorized_keys"),
			})
			f.Script = func(c runner.Cmd) ([]byte, error) {
				switch {
				case row.failOld && c.Name == "gpasswd" && slices.Contains(c.Args, "old"):
					return []byte("gpasswd: cannot lock /etc/group"), runnertest.Exit{Code: 1}
				case c.Name == "gpasswd":
					return nil, nil
				}
				return answer(c)
			}
			env := newEnv(t, f, f, t.TempDir())
			env.Host = fstest.MapFS{
				"etc/shadow":          {Data: []byte("web:!:19000:::::\n")},
				"etc/ssh/sshd_config": {},
				"etc/nsswitch.conf":   {Data: []byte("passwd: files\ngroup: files\n")},
			}
			ours := []rootgroups.Pair{pair("web", "old"), pair("web", "older")}
			var asked []Step
			before := func(s Step) error {
				asked = append(asked, s)
				if row.before == nil {
					return nil
				}
				return row.before(s)
			}
			res, err := env.Apply(context.Background(), linuxWant(map[string]Access{"web": {}, "api": {}}, ""), Record{Ours: ours}, before)
			log := f.Log()
			if err == nil || strings.Contains(log, `"useradd"`) || !slices.Equal(res.Ran, row.wantRan) {
				t.Errorf("Apply = %v, ran %v, log %q; want an error, no useradd, and only %v run", err, res.Ran, log, row.wantRan)
			}
			if want := []Step{removal("old"), removal("older")}; !slices.Equal(asked, want) {
				t.Errorf("before was called for %v; want it called ahead of each takeaway, %v", asked, want)
			}
			for _, want := range row.wantLogged {
				if !strings.Contains(log, want) {
					t.Errorf("log %q lacks %s", log, want)
				}
			}
		})
	}
}

func TestADirectoryHostTakesAwayPastAnAccountOrGroupThatItCannotAnswerForAndGivesItNothing(t *testing.T) {
	tr := newTree(t)
	a, b := tr.program("a"), tr.program("b")
	securePath := strings.Join(newEnv(t, installed(), installed(), "").Platform.SecurePath(), ":")
	dropIn := func(account string, sudo ...string) string { return Access{Sudo: sudo}.sudoers(account, securePath) }
	ours := []rootgroups.Pair{pair("gone", "old"), pair("gone", "www"), pair("web", "old"), pair("web", "www")}
	for _, row := range []struct {
		name      string
		sudo      []string
		groups    []string
		broken    bool
		unprinted bool
		ran       []Step
		refused   []error
	}{
		{"a narrowing that drops the sudo command and a group takes both from each account", nil, []string{"www"}, false,
			false, []Step{{Kind: RemoveSudoers, Account: "gone"}, {Kind: RemoveSudoers, Account: "web"},
				{Kind: RemoveFromGroup, Account: "gone", Group: "old"}, {Kind: RemoveFromGroup, Account: "web", Group: "old"}},
			[]error{ErrUninspected}},
		{"a widening gives the account that cannot be read nothing", []string{a, b}, []string{"old", "www"}, false,
			false, []Step{{Kind: WriteSudoers, Account: "web", Content: dropIn("web", a, b)}},
			[]error{ErrUninspected}},
		{"a group that cannot be read is refused, as on the gap of the listed groups' gids", []string{a}, []string{"old", "www", "dir"}, false,
			false, nil,
			[]error{ErrRootGroup, ErrUninspected, ErrRootGroup}},
		{"a group whose entry getent did not print is refused, as one that cannot be read", []string{a}, []string{"old", "www", "dir"}, false,
			true, nil,
			[]error{ErrRootGroup, ErrUninspected, ErrRootGroup}},
		{"getent cannot use the passwd database", nil, []string{"www"}, true, false, nil, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("gpasswd", "useradd", "usermod", "visudo")
			answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
				"getent passwd web": "web:x:1001:1001::/home/web:/bin/bash\n", "id -nG web": "web old www\n", sshdFor("web"): sshdSays(".ssh/authorized_keys"),
				"getent group old": "old:x:50:web,gone\n", "getent group www": "www:x:33:web,gone\n",
			})
			f.Script = func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == "visudo" || c.Name == "gpasswd":
					return nil, nil
				case row.broken && c.Name == "getent" && c.Args[0] == "passwd":
					return nil, runnertest.Exit{Code: 1}
				case row.unprinted && c.Name == "getent" && slices.Equal(c.Args, []string{"group", "dir"}):
					return nil, nil
				}
				return answer(c)
			}
			dir := t.TempDir()
			env := newEnv(t, f, f, dir)
			host := fstest.MapFS{
				"etc/nsswitch.conf":   {Data: []byte("passwd: files sss\ngroup: files sss\n")},
				"etc/shadow":          {Data: []byte("web:!:19000:::::\n")},
				"etc/ssh/sshd_config": {},
				"etc/group":           {Data: []byte("old:x:50:web,gone\nwww:x:33:web,gone\n")},
			}
			for _, account := range []string{"gone", "web"} {
				put(t, filepath.Join(dir, sudoersPrefix+account), dropIn(account, a))
				host[strings.TrimPrefix(dir, "/")+"/"+sudoersPrefix+account] = &fstest.MapFile{Data: []byte(dropIn(account, a))}
			}
			env.Host = host
			w := linuxWant(map[string]Access{"gone": {Groups: row.groups, Sudo: row.sudo}, "web": {Groups: row.groups, Sudo: row.sudo}}, "")
			res, err := env.Apply(t.Context(), w, Record{Applied: ours, Ours: ours}, nil)
			if (err != nil) != row.broken || !slices.Equal(res.Ran, row.ran) || len(res.Refused) != len(row.refused) {
				t.Fatalf("Apply = %v, ran %v, refused %v; want an error: %v, ran %v, refused %v", err, res.Ran, res.Refused, row.broken, row.ran, row.refused)
			}
			for i, err := range res.Refused {
				if !errors.Is(err, row.refused[i]) {
					t.Errorf("refusal %d is %v; want %v", i, err, row.refused[i])
				}
			}
		})
	}
}

func TestApplyTakesBackAndNamesTheMembershipsOfOursOfAnAccountThatTheHostLacks(t *testing.T) {
	removal := Step{Kind: RemoveFromGroup, Account: "gone", Group: "old"}
	for _, row := range []struct {
		name    string
		members string
		want    map[string]Access
		denied  string
		fail    bool
		ran     []Step
		lost    []string
		refused []error
	}{
		{"userdel took the account out of the group", "api", nil, "", false, []Step{removal}, []string{"gone"}, nil},
		{"the home of a listed account cannot be looked at", "api", map[string]Access{"fresh": {}}, "home/fresh", false, []Step{removal}, []string{"gone"},
			[]error{ErrHomeExists, fs.ErrPermission}},
		{"the group file lists the account and the removal fails", "api,gone", nil, "", true, nil, nil, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("gpasswd")
			answer := answers(nil)
			f.Script = func(c runner.Cmd) ([]byte, error) {
				if c.Name == "gpasswd" {
					return []byte("gpasswd: cannot lock /etc/group"), runnertest.Exit{Code: 1}
				}
				return answer(c)
			}
			env := newEnv(t, f, f, t.TempDir())
			env.Host = deniedPath{fstest.MapFS{
				"etc/nsswitch.conf":   {Data: []byte("passwd: files\ngroup: files\n")},
				"etc/shadow":          {},
				"etc/ssh/sshd_config": {},
				"etc/group":           {Data: []byte("old:x:50:" + row.members + "\n")},
			}, row.denied}
			res, err := env.Apply(t.Context(), linuxWant(row.want, ""), Record{Ours: []rootgroups.Pair{pair("gone", "old")}}, nil)
			if (err != nil) != row.fail || !slices.Equal(res.Ran, row.ran) || !slices.Equal(res.Lost, row.lost) {
				t.Errorf("Apply = %v, ran %v, lost %v; want an error: %v, %v run and %v lost", err, res.Ran, res.Lost, row.fail, row.ran, row.lost)
			}
			if len(res.Refused) != min(1, len(row.refused)) {
				t.Fatalf("Refused = %v; want %d refusal", res.Refused, min(1, len(row.refused)))
			}
			for _, why := range row.refused {
				if !errors.Is(res.Refused[0], why) {
					t.Errorf("Refused = %v; want it to wrap %v", res.Refused, why)
				}
			}
		})
	}
}

func TestTakeawaysStopWhereNoStepCanRun(t *testing.T) {
	steps := []Step{{Kind: RemoveFromGroup, Account: "web", Group: "old"}, {Kind: RemoveFromGroup, Account: "web", Group: "older"}}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	f := installed("gpasswd")
	env := newEnv(t, f, f, t.TempDir())
	ran, err := env.runTakeaways(cancelled, steps, nil)
	if err == nil || len(ran) != 0 || f.Log() != "" {
		t.Errorf("runTakeaways = %v, %v, log %q; want an error, no step run and nothing in the log", ran, err, f.Log())
	}
}
