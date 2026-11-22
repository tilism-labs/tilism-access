package accounts

import (
	"context"
	"errors"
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
