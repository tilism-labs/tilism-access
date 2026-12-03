package accounts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func newEnv(t *testing.T, f *runnertest.Fake, paths runner.PathFinder, sudoersDir string) Env {
	t.Helper()
	tools := runner.NewTools(paths)
	v := linux.OS(tools.Have).Variants[0]
	p, err := platform.DecodeProfile(v.Profile)
	if err != nil {
		t.Fatal(err)
	}
	p.SudoersDir = sudoersDir
	return Env{Runner: f, Host: fstest.MapFS{}, Platform: v.New(p, fstest.MapFS{}, fstest.MapFS{}), Tools: tools}
}

func installed(names ...string) *runnertest.Fake {
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	return &runnertest.Fake{Have: have}
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunMakesEachChangeThroughTheRunnerAndInstallsTheDropInAfterVisudo(t *testing.T) {
	f := installed("useradd", "usermod", "gpasswd", "visudo")
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name == "id" {
			return []byte("web old\n"), nil
		}
		return nil, nil
	}
	dir := t.TempDir()
	env := newEnv(t, f, f, dir)
	f.Subst = [][2]string{{dir, "$SUDOERS"}}
	f.Rewrite = []runnertest.Rewrite{{Re: regexp.MustCompile(`\.tlmaccess-check-[0-9a-f]{16}`), To: ".tlmaccess-check-RANDOM"}}
	put(t, filepath.Join(dir, "tlmaccess-gone"), "stale\n")
	content := Access{Sudo: []string{"/usr/bin/df -h"}}.sudoers("web", "/usr/bin:/bin")
	steps := []Step{
		{Kind: RemoveSudoers, Account: "gone"},
		{Kind: RemoveFromGroup, Account: "web", Group: "old"},
		{Kind: CreateAccount, Account: "web"},
		{Kind: AddToGroup, Account: "web", Group: "www"},
		{Kind: WriteSudoers, Account: "web", Content: content},
	}
	if _, err := env.runSteps(context.Background(), steps, nil); err != nil {
		t.Fatal(err)
	}
	runnertest.Golden(t, "run", f.Log())
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "tlmaccess-web" {
		t.Errorf("sudoers directory = %v, %v; want only tlmaccess-web", entries, err)
	}
}

func TestRemovingAMembershipThatIsAlreadyGoneIsDoneAndDoesNotStopTheRun(t *testing.T) {
	for _, row := range []struct {
		name    string
		id      string
		group   string
		wantRun bool
		wantErr bool
	}{
		{"the account is not in the group", "web www\n", "", false, false},
		{"id cannot say, and there is no group file, so gpasswd runs and fails", "", "", true, true},
		{"id cannot say, and the group file lists the account, so gpasswd runs and fails", "", "www:x:33:\nold:x:50:api,web\n", true, true},
		{"id cannot say, and the group file does not list the account", "", "old:x:50:api,webmaster\n", false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("gpasswd", "useradd")
			f.Script = func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == "id" && row.id == "":
					return nil, runnertest.Exit{Code: 1}
				case c.Name == "id":
					return []byte(row.id), nil
				case c.Name == "gpasswd" && !strings.Contains(row.id, "old"):
					return []byte("gpasswd: user 'web' is not a member of 'old'"), runnertest.Exit{Code: 3}
				}
				return nil, nil
			}
			env := newEnv(t, f, f, t.TempDir())
			if row.group != "" {
				env.Host = fstest.MapFS{"etc/group": {Data: []byte(row.group)}}
			}
			_, err := env.runSteps(context.Background(), []Step{{Kind: RemoveFromGroup, Account: "web", Group: "old"}, {Kind: CreateAccount, Account: "api"}}, nil)
			ran := strings.Contains(f.Log(), `"gpasswd" "-d" "web" "old"`)
			if (err != nil) != row.wantErr || ran != row.wantRun || strings.Contains(f.Log(), `"useradd"`) == row.wantErr {
				t.Errorf("runSteps = %v, log %q; want error %v, gpasswd run %v, and the create run only without an error", err, f.Log(), row.wantErr, row.wantRun)
			}
		})
	}
}

func TestAFailedCreateLeavesTheRewrittenDropInInstalled(t *testing.T) {
	f := installed("useradd", "visudo")
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name == "useradd" {
			return []byte("useradd: group api exists"), runnertest.Exit{Code: 9}
		}
		return nil, nil
	}
	dir := t.TempDir()
	env := newEnv(t, f, f, dir)
	wide, less := Access{Sudo: []string{"/usr/bin/df -h", "/usr/bin/uptime"}}, Access{Sudo: []string{"/usr/bin/df -h"}}
	put(t, filepath.Join(dir, "tlmaccess-web"), wide.sudoers("web", ""))
	steps, refused := planned(linuxWant(map[string]Access{"web": less, "api": {}}, ""),
		Current{Accounts: map[string]Account{"web": {UID: "1001", Locked: true}}, Sudoers: map[string]string{"web": wide.sudoers("web", "")}})
	if len(refused) > 0 {
		t.Fatalf("Plan refused %v", refused)
	}
	if _, err := env.runSteps(context.Background(), steps, nil); err == nil {
		t.Fatal("Run succeeded; want the failed useradd")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "tlmaccess-web")); string(got) != less.sudoers("web", "") { //nolint:gosec // G304: a fixture
		t.Errorf("drop-in = %q; want the rewritten one", got)
	}
}

func TestApplyTakesAllOfTilismsAccessFromARefusedAccountAndReturnsTheRefusalApartFromTheRunsFailure(t *testing.T) {
	f := installed("visudo", "gpasswd")
	answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
		"getent passwd deploy": "deploy:x:1001:1001::/home/deploy:/bin/bash\n", "id -nG deploy": "deploy www\n", sshdFor("deploy"): sshdSays(".ssh/authorized_keys"),
		"getent group www": "www:x:33:deploy\n",
	})
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name == "visudo" || c.Name == "gpasswd" {
			return nil, nil
		}
		return answer(c)
	}
	dir := t.TempDir()
	env := newEnv(t, f, f, dir)
	access := Access{Groups: []string{"www"}, Sudo: []string{"/usr/bin/uptime"}}
	put(t, filepath.Join(dir, "tlmaccess-deploy"), access.sudoers("deploy", ""))
	env.Host = fstest.MapFS{
		"etc/shadow":          {Data: []byte("deploy:$6$salt$hash:19000:::::\n")},
		"etc/ssh/sshd_config": {},
		strings.TrimPrefix(dir, "/") + "/tlmaccess-deploy": {Data: []byte(access.sudoers("deploy", ""))},
	}
	res, err := env.Apply(context.Background(), linuxWant(map[string]Access{"deploy": access}, ""), Record{Ours: []rootgroups.Pair{pair("deploy", "www")}}, nil)
	if err != nil || !errors.Is(errors.Join(res.Refused...), ErrOwnLogin) {
		t.Errorf("Apply = %v, %v; want the refusal of deploy apart from a nil failure", res.Refused, err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "tlmaccess-deploy")); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("drop-in of deploy: stat error %v; want it removed", statErr)
	}
	if !strings.Contains(f.Log(), `combined "gpasswd" "-d" "deploy" "www"`) {
		t.Errorf("log = %q; want deploy taken out of www", f.Log())
	}
}

func TestApplyRemovesTheDropInWhereVisudoDoesNotAcceptTheDropInsFormAndKeepsItWhenTheRunIsCancelled(t *testing.T) {
	for _, row := range []struct {
		name    string
		check   func(cancel func()) error
		wantErr error
		want    string
		text    string
	}{
		{"a visudo that refuses the form", func(func()) error { return runnertest.Exit{Code: 1} }, ErrOldSudo, "gone", "visudo version 1.9.2"},
		{"a visudo that cannot be started", func(func()) error { return runner.ErrNotInstalled }, ErrOldSudo, "gone", "could not be run"},
		{"a visudo killed by a signal", func(func()) error { return runnertest.Exit{Code: -1} }, ErrOldSudo, "gone", "killed by a signal"},
		{"a visudo that accepts the form", func(func()) error { return nil }, nil, "new", ""},
		{"a run cancelled while visudo checks the form", func(cancel func()) error {
			cancel()
			return runnertest.Exit{Code: -1}
		}, context.Canceled, "old", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := installed()
			answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
				"getent passwd deploy": "deploy:x:1001:1001::/home/deploy:/bin/bash\n", "id -nG deploy": "deploy\n", sshdFor("deploy"): sshdSays(".ssh/authorized_keys"),
				"visudo -V": "visudo version 1.9.2\nvisudo grammar version 48\n",
			})
			f.Script = func(c runner.Cmd) ([]byte, error) {
				if c.Name == "visudo" && c.Args[0] == "-cf" {
					return nil, row.check(cancel)
				}
				return answer(c)
			}
			dir := t.TempDir()
			env := newEnv(t, f, f, dir)
			access := Access{Sudo: []string{newTree(t).program("job")}}
			old := sudoersHeader + "deploy ALL=(root) NOPASSWD: " + access.Sudo[0] + " \"\"\n"
			put(t, filepath.Join(dir, "tlmaccess-deploy"), old)
			env.Host = fstest.MapFS{
				"etc/shadow":          {Data: []byte("deploy:!:19000:::::\n")},
				"etc/ssh/sshd_config": {},
				strings.TrimPrefix(dir, "/") + "/tlmaccess-deploy": {Data: []byte(old)},
			}
			res, aerr := env.Apply(ctx, linuxWant(map[string]Access{"deploy": access}, ""), Record{}, nil)
			err := errors.Join(aerr, errors.Join(res.Refused...))
			entries, _ := os.ReadDir(dir)
			kept, _ := os.ReadFile(filepath.Join(dir, "tlmaccess-deploy")) //nolint:gosec // G304: a fixture
			got := "gone"
			switch {
			case len(entries) == 1 && string(kept) == old:
				got = "old"
			case len(entries) == 1 && strings.Contains(string(kept), cmndSpec):
				got = "new"
			case len(entries) != 0:
				got = fmt.Sprintf("%d files", len(entries))
			}
			oldSudo := !errors.Is(row.wantErr, ErrOldSudo) && errors.Is(err, ErrOldSudo)
			if !errors.Is(err, row.wantErr) || oldSudo || got != row.want || row.text != "" && !strings.Contains(err.Error(), row.text) {
				t.Errorf("Apply = %v, drop-in %s; want %v, the drop-in %s, and a reason with %q", err, got, row.wantErr, row.want, row.text)
			}
		})
	}
}

func TestRunDoesNotInstallADropInThatVisudoRefuses(t *testing.T) {
	f := installed("visudo")
	f.Script = func(runner.Cmd) ([]byte, error) { return []byte("syntax error"), runnertest.Exit{Code: 1} }
	dir := t.TempDir()
	env := newEnv(t, f, f, dir)
	dropIn := filepath.Join(dir, "tlmaccess-web")
	put(t, dropIn, "old\n")
	_, err := env.runSteps(context.Background(), []Step{{Kind: WriteSudoers, Account: "web", Content: "web ALL=(ALL) NOPASSWD: ALL\n"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("Run = %v; want visudo's refusal", err)
	}
	if got, _ := os.ReadFile(dropIn); string(got) != "old\n" { //nolint:gosec // G304: a fixture
		t.Errorf("drop-in = %q; want the old one kept", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("sudoers directory holds %d files; want the old drop-in only, with no temporary file", len(entries))
	}
}

func TestRunStopsBeforeAStepWhoseJournalEntryFailed(t *testing.T) {
	f := installed("useradd")
	env := newEnv(t, f, f, t.TempDir())
	_, err := env.runSteps(context.Background(), []Step{{Kind: CreateAccount, Account: "web"}}, func(Step) error { return errors.New("disk full") })
	if err == nil || f.Log() != "" {
		t.Errorf("Run = %v, log %q; want the journal's error and nothing run", err, f.Log())
	}
}

type replaceable struct {
	*runnertest.Fake
	tool string
}

func (r replaceable) Path(name string) (string, error) {
	if name == r.tool {
		return "", fmt.Errorf("%w: %s", runner.ErrUnsafeTool, name)
	}
	return r.Fake.Path(name)
}

func probeEnv(t *testing.T, tools []string, nologin bool, passwd, shadow, gids string) (env Env, f *runnertest.Fake, stdin *string) {
	t.Helper()
	f, stdin = installed(append(tools, "id")...), new(string)
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Stdin != nil {
			b, err := io.ReadAll(c.Stdin)
			*stdin = string(b)
			return nil, err
		}
		switch {
		case c.Name == "getent" && passwd != "":
			return []byte(passwd + "\n"), nil
		case c.Name == "getent":
			return nil, runnertest.Exit{Code: 2}
		case c.Name == "id":
			return []byte(gids + "\n"), nil
		}
		return nil, nil
	}
	env = newEnv(t, f, f, t.TempDir())
	files := fstest.MapFS{}
	if nologin {
		files["usr/sbin/nologin"] = &fstest.MapFile{}
	}
	v := linux.OS(func(tool string) bool { return slices.Contains(tools, tool) }).Variants[0]
	p, err := platform.DecodeProfile(v.Profile)
	if err != nil {
		t.Fatal(err)
	}
	env.Platform = v.New(p, files, files)
	env.Host = fstest.MapFS{
		"etc/nsswitch.conf": {Data: []byte("passwd: files\n")},
		"etc/shadow":        {Data: []byte(shadow)},
		"etc/group":         {Data: []byte(probeGroupFile)},
	}
	return env, f, stdin
}

func hostFiles(t *testing.T, env Env) fstest.MapFS {
	t.Helper()
	files, ok := env.Host.(fstest.MapFS)
	if !ok {
		t.Fatalf("the host is %T, not a MapFS", env.Host)
	}
	return files
}

const probeGroupFile = "tlmaccess-probe:x:998:\n"

func TestEnsureProbeAccountMakesTheAccountWithAPasswordFieldOfStarWhereTheHostLacksIt(t *testing.T) {
	const useradd = `"useradd" "-r" "-M" "-U" "-d" "/nonexistent" "-s" "/usr/sbin/nologin" "-p" "*" "tlmaccess-probe"`
	const adduser = `"adduser" "-S" "-D" "-H" "-h" "/nonexistent" "-s" "/usr/sbin/nologin" "-G" "tlmaccess-probe" "tlmaccess-probe"`
	const addgroup = `"addgroup" "-S" "tlmaccess-probe"`
	for _, row := range []struct {
		name      string
		tools     []string
		nologin   bool
		refuse    error
		wantErr   string
		ran       []string
		wantStdin string
		recorded  bool
	}{
		{"useradd makes the star itself", []string{"useradd"}, true, nil, "", []string{useradd}, "", true},
		{"adduser leaves a bang, and chpasswd sets the star, in a group that addgroup made", []string{"adduser", "addgroup", "chpasswd"}, true, nil, "",
			[]string{addgroup, adduser, `"chpasswd" "-e"`}, "tlmaccess-probe:*\n", true},
		{"no no-login shell", []string{"useradd"}, false, nil, "no no-login shell", nil, "", false},
		{"the caller cannot record the account", []string{"useradd"}, true, errors.New("disk full"), "disk full", nil, "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			env, f, stdin := probeEnv(t, row.tools, row.nologin, "", "", "")
			var recorded []Step
			err := env.EnsureProbeAccount(t.Context(), Record{}, func(s Step) error { recorded = append(recorded, s); return row.refuse })
			ran := f.Log()
			missing := slices.ContainsFunc(row.ran, func(want string) bool { return !strings.Contains(ran, want) })
			failed := err != nil
			if failed != (row.wantErr != "") || (failed && !strings.Contains(err.Error(), row.wantErr)) || missing || (row.ran == nil && strings.Contains(ran, "combined")) ||
				*stdin != row.wantStdin || (len(recorded) == 1) != row.recorded {
				t.Errorf("EnsureProbeAccount = %v, log %q, stdin %q, recorded %v; want an error with %q, %q, stdin %q, recorded %v", err, ran, *stdin, recorded, row.wantErr, row.ran, row.wantStdin, row.recorded)
			}
		})
	}
}

func TestEnsureProbeAccountAdoptsOnlyTheAccountThatTilismMade(t *testing.T) {
	const (
		passwd = "tlmaccess-probe:x:998:998::/nonexistent:/usr/sbin/nologin"
		shadow = "tlmaccess-probe:*:19000:0:99999:7:::\n"
	)
	busybox, shadowutils := []string{"adduser", "chpasswd"}, []string{"useradd"}
	for _, row := range []struct {
		name      string
		tools     []string
		created   bool
		passwd    string
		shadow    string
		gids      string
		etcGroup  string
		want      string
		wantStdin string
	}{
		{"the account that Tilism Access made", shadowutils, true, passwd, shadow, "998", "", "", ""},
		{"an account of that name that Tilism Access did not make", busybox, false, passwd, strings.Replace(shadow, ":*:", ":!:", 1), "998", "", "did not make", ""},
		{"a login shell", shadowutils, true, strings.Replace(passwd, "/usr/sbin/nologin", "/bin/bash", 1), shadow, "998", "", "shell", ""},
		{"a login shell and a locked password", busybox, true, strings.Replace(passwd, "/usr/sbin/nologin", "/bin/bash", 1), strings.Replace(shadow, ":*:", ":!:", 1), "998", "", "shell", ""},
		{"a locked password that a crash left, where adduser made the account", busybox, true, passwd, strings.Replace(shadow, ":*:", ":!:", 1), "998", "", "", "tlmaccess-probe:*\n"},
		{"a usable password, where useradd made the account", shadowutils, true, passwd, strings.Replace(shadow, ":*:", ":$6$x$y:", 1), "998", "", "password field", ""},
		{"a home directory", shadowutils, true, strings.Replace(passwd, "/nonexistent", "/home/tlmaccess-probe", 1), shadow, "998", "", "home", ""},
		{"its own gid twice, as BusyBox's adduser makes the account a member of its own group", busybox, true, passwd, shadow, "998 998", "", "", ""},
		{"a supplementary group, a directory's group of the same name with another gid included", shadowutils, true, passwd, shadow, "998 5000", "", "other groups", ""},
		{"a primary group that the host's defaults gave, where no local group has the account's name", shadowutils, true,
			strings.Replace(passwd, ":998:998:", ":998:100:", 1), shadow, "100", "users:x:100:\n", "remove only the account tlmaccess-probe", ""},
		{"an empty primary gid, which no absent group may be taken to have", shadowutils, true,
			strings.Replace(passwd, ":998:998:", ":998::", 1), shadow, "998", "users:x:100:\n", "remove only the account tlmaccess-probe", ""},
		{"a primary group with another gid than the local group of the account's name", shadowutils, true,
			strings.Replace(passwd, ":998:998:", ":998:100:", 1), shadow, "100", "", "remove the account tlmaccess-probe and the local group tlmaccess-probe", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			env, f, stdin := probeEnv(t, row.tools, true, row.passwd, row.shadow, row.gids)
			if row.etcGroup != "" {
				hostFiles(t, env)["etc/group"] = &fstest.MapFile{Data: []byte(row.etcGroup)}
			}
			var rec Record
			if row.created {
				rec.Created = []string{"tlmaccess-probe"}
			}
			err := env.EnsureProbeAccount(t.Context(), rec, nil)
			refused := errors.Is(err, ErrProbeAccount) && strings.Contains(err.Error(), row.want)
			ran := strings.Contains(f.Log(), "combined")
			if (row.want == "") != (err == nil) || (row.want != "" && !refused) || ran != (row.wantStdin != "") || *stdin != row.wantStdin {
				t.Errorf("EnsureProbeAccount = %v, log %q, stdin %q; want a refusal that says %q, or none for \"\", and stdin %q", err, f.Log(), *stdin, row.want, row.wantStdin)
			}
		})
	}
}

type accountTools struct {
	host   fstest.MapFS
	groups map[string]string
	member map[string]bool
	gids   string
	passwd string
}

func (a *accountTools) answer(c runner.Cmd) ([]byte, error) {
	name := c.Args[len(c.Args)-1]
	_, exists := a.groups[name]
	switch {
	case c.Name == "getent" && a.passwd != "":
		return []byte(a.passwd + "\n"), nil
	case c.Name == "getent":
		return nil, runnertest.Exit{Code: 2}
	case c.Name == "id":
		return []byte(a.gids + "\n"), nil
	case c.Name == "addgroup" && exists:
		return []byte("addgroup: group '" + name + "' in use"), runnertest.Exit{Code: 1}
	case c.Name == "useradd" && exists:
		return []byte("useradd: group " + name + " exists - if you want to add this user to that group, use -g."), runnertest.Exit{Code: 9}
	case c.Name == "addgroup":
		a.makeGroup(name)
	case c.Name == "useradd":
		a.makeGroup(name)
		a.makeAccount(name, a.groups[name])
	case c.Name == "adduser" && !slices.Contains(c.Args, "-G"):
		a.makeAccount(name, "65533")
	case c.Name == "adduser":
		group := c.Args[slices.Index(c.Args, "-G")+1]
		gid, ok := a.groups[group]
		if !ok {
			return []byte("unknown group"), runnertest.Exit{Code: 1}
		}
		a.makeAccount(name, gid)
		a.gids, a.member[group] = gid+" "+gid, true
		a.writeGroups()
	}
	return nil, nil
}

func (a *accountTools) makeGroup(name string) {
	a.groups[name] = "998"
	a.writeGroups()
}

func (a *accountTools) makeAccount(name, gid string) {
	a.passwd, a.gids = name+":x:998:"+gid+"::/nonexistent:/usr/sbin/nologin", gid
}

func (a *accountTools) writeGroups() {
	var text strings.Builder
	for _, name := range slices.Sorted(maps.Keys(a.groups)) {
		members := ""
		if a.member[name] {
			members = "tlmaccess-probe"
		}
		fmt.Fprintf(&text, "%s:x:%s:%s\n", name, a.groups[name], members)
	}
	a.host["etc/group"] = &fstest.MapFile{Data: []byte(text.String())}
}

func TestTheProbeAccountThatTheHostsToolsMadeIsAdoptedByTheNextRunAndAForeignGroupRefusesIt(t *testing.T) {
	for _, row := range []struct {
		name         string
		tools        []string
		foreignGroup bool
		wantFirst    string
	}{
		{"shadow-utils", []string{"useradd"}, false, ""},
		{"BusyBox", []string{"adduser", "addgroup", "chpasswd"}, false, ""},
		{"shadow-utils with a group of that name", []string{"useradd"}, true, `the group "tlmaccess-probe" exists`},
		{"BusyBox with a group of that name", []string{"adduser", "addgroup", "chpasswd"}, true, `the group "tlmaccess-probe" exists`},
	} {
		t.Run(row.name, func(t *testing.T) {
			const shadow = "tlmaccess-probe:*:19000:0:99999:7:::\n"
			env, f, _ := probeEnv(t, row.tools, true, "", shadow, "")
			host := &accountTools{host: hostFiles(t, env), groups: map[string]string{}, member: map[string]bool{}}
			delete(host.host, "etc/group")
			if row.foreignGroup {
				host.groups["tlmaccess-probe"] = "5000"
				host.writeGroups()
			}
			f.Script = func(c runner.Cmd) ([]byte, error) { return host.answer(c) }
			rec := Record{Created: []string{"tlmaccess-probe"}}
			first := env.EnsureProbeAccount(t.Context(), rec, nil)
			var second error
			if row.wantFirst == "" {
				second = env.EnsureProbeAccount(t.Context(), rec, nil)
			}
			if row.wantFirst == "" && (first != nil || second != nil) ||
				row.wantFirst != "" && (first == nil || !strings.Contains(first.Error(), row.wantFirst) || host.passwd != "") {
				t.Errorf("first run %v, second run %v, passwd %q; want the account made and adopted, or the error %q and no account", first, second, host.passwd, row.wantFirst)
			}
		})
	}
}

func TestTheProbeAccountsErrorAdvisesRemovingTheGroupOnlyWhereTheGroupExists(t *testing.T) {
	useradd, busybox := []string{"useradd"}, []string{"adduser", "addgroup", "chpasswd"}
	for _, row := range []struct {
		name   string
		tools  []string
		failed string
		err    error
		out    string
		advice bool
	}{
		{"useradd, group exists", useradd, "useradd", runnertest.Exit{Code: 9}, "useradd: group tlmaccess-probe exists - if you want to add this user to that group, use -g.", true},
		{"group step printing pw groupadd's text", busybox, "addgroup", runnertest.Exit{Code: 65}, "pw: group name `tlmaccess-probe' already exists", true},
		{"addgroup, group in use", busybox, "addgroup", runnertest.Exit{Code: 1}, "addgroup: group 'tlmaccess-probe' in use", true},
		{"addgroup, a stale lock file", busybox, "addgroup", runnertest.Exit{Code: 1}, "addgroup: can't create '/etc/group+': File exists", false},
		{"useradd, passwd file locked", useradd, "useradd", runnertest.Exit{Code: 10}, "useradd: cannot lock /etc/passwd; try again later.", false},
		{"adduser, cut by the time limit", busybox, "adduser", context.DeadlineExceeded, "", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			env, f, _ := probeEnv(t, row.tools, true, "", "", "")
			f.Script = func(c runner.Cmd) ([]byte, error) {
				if c.Name == row.failed {
					return []byte(row.out), row.err
				}
				if c.Name == "getent" {
					return nil, runnertest.Exit{Code: 2}
				}
				return nil, nil
			}
			err := env.EnsureProbeAccount(t.Context(), Record{}, nil)
			advised := err != nil && strings.Contains(err.Error(), `remove it, and the next run makes the group and the account`)
			if err == nil || !errors.Is(err, row.err) || advised != row.advice {
				t.Errorf("EnsureProbeAccount = %v; want an error that wraps %v and advises removing the group: %v", err, row.err, row.advice)
			}
		})
	}
}

func TestAnUnsafeToolIsAnErrorAndAMissingOneSendsTheCreateToBusyBox(t *testing.T) {
	for _, row := range []struct {
		name    string
		unsafe  string
		wantErr error
		busybox bool
	}{
		{"useradd that can be replaced, with adduser installed", "useradd", runner.ErrUnsafeTool, false},
		{"useradd that is not installed, with adduser installed", "", nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("adduser")
			env := newEnv(t, f, replaceable{f, row.unsafe}, t.TempDir())
			_, err := env.runSteps(context.Background(), []Step{{Kind: CreateAccount, Account: "web"}}, nil)
			if !errors.Is(err, row.wantErr) || strings.Contains(f.Log(), "combined \"adduser\"") != row.busybox {
				t.Errorf("Run = %v, log %q; want error %v and adduser run: %v", err, f.Log(), row.wantErr, row.busybox)
			}
		})
	}
}
