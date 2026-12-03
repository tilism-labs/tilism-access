package rootreach

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func plain() facts {
	return facts{
		Family: rootgroups.Linux, UID: "1001", Groups: []string{"web"}, GIDs: []string{"1001"},
		UID0: map[string]bool{"root": true, "toor": true}, ListedGIDs: map[string]string{"999": "docker"},
	}
}

const header = "User web may run the following commands on host:\n"

func TestWhyNamesEachWayIntoRootAndNothingElse(t *testing.T) {
	grant := map[string][]string{"deploy": {"/bin/ls"}}
	for _, row := range []struct {
		name string
		edit func(*facts)
		want string
	}{
		{"an ordinary account", func(*facts) {}, ""},
		{"uid 0", func(f *facts) { f.UID = "0" }, "uid 0"},
		{"an alias of root's uid", func(f *facts) { f.UID0["web"] = true }, "uid 0"},
		{"a listed group by name", func(f *facts) { f.Groups = []string{"web", "docker"} }, `group "docker"`},
		{"a group that has a listed gid under another name", func(f *facts) { f.Groups, f.GIDs = []string{"ops"}, []string{"999"} }, "gid of docker"},
		{"a NOPASSWD rule that runs as anyone", func(f *facts) { f.SudoL = header + "    (ALL) NOPASSWD: ALL" }, "sudo rule"},
		{"a rule that runs as an alias of root's uid", func(f *facts) { f.SudoL = header + "    (toor) /bin/ls" }, "sudo rule"},
		{"a rule that runs as an account the role does not name", func(f *facts) { f.SudoL = header + "    (deploy) /bin/ls" }, "sudo rule"},
		{"a rule that is exactly the role's grant", func(f *facts) { f.SudoL, f.Allowed = header+"    (deploy) NOPASSWD: /bin/ls", grant }, ""},
		{"a rule that is the role's grant as Tilism Access's drop-in gives it, to run in /", func(f *facts) {
			f.SudoL, f.Allowed = header+"    (deploy) CWD=/ NOPASSWD: /bin/ls", grant
		}, ""},
		{"a rule of 2 commands as sudo 1.9.17 prints Tilism Access's drop-in, with CWD=/ again before the second", func(f *facts) {
			f.SudoL, f.Allowed = header+"    (deploy) CWD=/ NOPASSWD: /bin/ls, CWD=/ /bin/cat", map[string][]string{"deploy": {"/bin/ls", "/bin/cat"}}
		}, ""},
		{"a rule that runs the role's command in a directory other than /", func(f *facts) {
			f.SudoL, f.Allowed = header+"    (deploy) CWD=/tmp NOPASSWD: /bin/ls", grant
		}, "broader"},
		{"a rule with a command the role does not grant", func(f *facts) { f.SudoL, f.Allowed = header+"    (deploy) /bin/ls, /bin/cat", grant }, "broader"},
		{"a rule that runs as a listed group", func(f *facts) {
			f.SudoL, f.Allowed, f.GroupGID = header+"    (deploy : docker) /bin/ls", grant, map[string]string{"docker": "5"}
		}, `group "docker"`},
		{"a rule that runs as a group with a listed gid", func(f *facts) {
			f.SudoL, f.Allowed, f.GroupGID = header+"    (deploy : ops) /bin/ls", grant, map[string]string{"ops": "999"}
		}, `group "ops"`},
		{"a rule that runs as a group the host does not have", func(f *facts) { f.SudoL, f.Allowed = header+"    (deploy : gone) /bin/ls", grant }, `group "gone"`},
		{"a rule that runs as an ordinary group", func(f *facts) {
			f.SudoL, f.Allowed, f.GroupGID = header+"    (deploy : ops) /bin/ls", grant, map[string]string{"ops": "1500"}
		}, ""},
		{"a rule that names a group and no user", func(f *facts) {
			f.SudoL, f.GroupGID = header+"    ( : ops) /bin/ls", map[string]string{"ops": "1500"}
		}, "no run-as user"},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := plain()
			row.edit(&f)
			got := why("web", f)
			if (row.want == "") != (got == "") || !strings.Contains(got, row.want) {
				t.Errorf("why = %q, want a reason with %q", got, row.want)
			}
		})
	}
}

func TestSudoTextReadsSudosOwnOutputAndRefusesAnythingElse(t *testing.T) {
	wrapped := header + "    (root) NOPASSWD: /usr/bin/apt-get update,\n        /usr/bin/apt-get upgrade\n"
	const none = "User web is not allowed to run sudo on host.\n"
	for _, row := range []struct {
		name, out, stderr string
		err               error
		wantText          string
		wantErr           bool
	}{
		{"sudo is not installed", "", "", runner.ErrNotInstalled, "", false},
		{"an account with no rules", none, "", runnertest.Exit{Code: 1}, none, false},
		{"a command that sudo wrapped", wrapped, "", nil, header + "    (root) NOPASSWD: /usr/bin/apt-get update, /usr/bin/apt-get upgrade\n", false},
		{"a run that failed after it listed rules", header + "    (ALL) ALL\n", "", errors.New("signal: killed"), "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := sudoText([]byte(row.out), []byte(row.stderr), row.err)
			if got != row.wantText || (err != nil) != row.wantErr {
				t.Errorf("sudoText = %q, %v; want %q, error %v", got, err, row.wantText, row.wantErr)
			}
		})
	}
	if got := ruleCommands("(root) NOPASSWD: SETENV: /bin/a, /bin/b"); len(got) != 2 || got[0] != "/bin/a" || got[1] != "/bin/b" {
		t.Errorf("ruleCommands = %q, want the 2 commands without their tags", got)
	}
}
