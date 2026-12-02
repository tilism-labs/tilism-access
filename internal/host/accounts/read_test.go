package accounts

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func answers(table map[string]string) func(runner.Cmd) ([]byte, error) {
	return func(c runner.Cmd) ([]byte, error) {
		if out, ok := table[strings.Join(append([]string{c.Name}, c.Args...), " ")]; ok {
			return []byte(out), nil
		}
		return nil, runnertest.Exit{Code: 2}
	}
}

func sshdFor(user string) string {
	return "sshd -T -f /etc/ssh/sshd_config -C user=" + user + ",host=localhost,addr=127.0.0.1"
}

func sshdSays(files string) string {
	return "port 22\nauthorizedkeysfile " + files + "\nauthorizedkeyscommand none\n"
}

func TestReadReportsTheAccountsGroupsHomesAndDropInsOfTheHost(t *testing.T) {
	f := installed()
	answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
		"getent passwd web":    "web:x:1001:1001::/home/web:/bin/bash\n",
		"id -nG web":           "web www\n",
		sshdFor("web"):         sshdSays(".ssh/authorized_keys2"),
		"getent passwd rt":     "rt:x:1002:1002::/home/rt:/bin/bash\n",
		"id -nG rt":            "rt\n",
		sshdFor("rt"):          sshdSays(".ssh/authorized_keys .ssh/authorized_keys2"),
		"getent passwd svc":    "svc:x:033:33::/var/www:/usr/sbin/nologin\n",
		"id -nG svc":           "svc\n",
		sshdFor("svc"):         sshdSays(".ssh/authorized_keys"),
		"getent passwd old":    "old:x:1003:1003::/home/old:/bin/bash\n",
		"id -nG old":           "old docker\n",
		"getent group www":     "www:x:33:web\n",
		"getent group ops":     "ops:x:999:\n",
		"getent group docker":  "docker:x:999:\n",
		"getent passwd nobody": "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
		"id -nG nobody":        "nobody\n",
		sshdFor("nobody"):      sshdSays(".ssh/authorized_keys"),
		"getent passwd krb":    "krb:x:1004:1004::/home/krb:/bin/bash\n",
		"id -nG krb":           "krb\n",
		sshdFor("krb"):         sshdSays(".ssh/authorized_keys"),
	})
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name == "visudo" {
			return nil, nil
		}
		return answer(c)
	}
	dir := t.TempDir()
	env := newEnv(t, f, f, dir)
	sd := strings.TrimPrefix(dir, "/")
	env.Host = fstest.MapFS{
		"etc/shadow":                        {Data: []byte("web:$6$salt$hash:19000:0:99999:7:::\nrt:!:19000:0:99999:7:::\nsvc:*:19000:0:99999:7:::\nold:$6$salt$hash:::\nnobody:*:19000:::::\nkrb:!:19000:::::\n")},
		"etc/ssh/sshd_config":               {Data: []byte("PermitRootLogin no\n")},
		"home/krb/.shosts":                  {},
		"home/taken":                        {Mode: fs.ModeDir},
		"home/rt/.ssh/authorized_keys":      {Data: []byte("ssh-ed25519 AAAA")},
		"home/rt/.ssh/authorized_keys2":     {},
		"home/web/.ssh/authorized_keys2":    {},
		sd + "/tlmaccess-web":               {Data: []byte(sudoersHeader + "web line\n")},
		sd + "/tlmaccess-link":              {Mode: fs.ModeSymlink, Data: []byte("/etc/passwd")},
		sd + "/tlmaccess-foreign":           {Data: []byte("written by someone else\n")},
		sd + "/tlmaccess-dir/inner":         {},
		sd + "/90-cloud-init-users":         {Data: []byte("not ours\n")},
		sd + "/tlmaccess-Not_An_Account":    {},
		sd + "/tlmaccess-web.dpkg-old":      {},
		sd + "/.tlmaccess-check-0123456789": {},
	}
	tr := newTree(t)
	closed, loose := tr.program("closed"), tr.file(tr.loose, "loose", "\x7fELF", 0o755)
	w := linuxWant(map[string]Access{"web": {Groups: []string{"www", "nope", "ops"}, Sudo: []string{closed}, SudoAs: map[string][]string{"app": {loose}}},
		"taken": {}, "free": {}, "svc": {}, "nobody": {}, "krb": {}}, "rt")
	rec := Record{Ours: []rootgroups.Pair{pair("old", "docker")}}
	got, err := env.read(context.Background(), w, rec)
	if err != nil {
		t.Fatal(err)
	}
	want := Current{
		Record: rec,
		Accounts: map[string]Account{
			"web":    {UID: "1001", Groups: []string{"web", "www"}},
			"rt":     {UID: "1002", Groups: []string{"rt"}, Locked: true, WayIn: "/home/rt/.ssh/authorized_keys"},
			"svc":    {UID: "33", Groups: []string{"svc"}, Service: true, Locked: true},
			"old":    {UID: "1003", Groups: []string{"old", "docker"}},
			"nobody": {UID: "65534", Groups: []string{"nobody"}, Service: true, Locked: true},
			"krb":    {UID: "1004", Groups: []string{"krb"}, Locked: true, WayIn: "/home/krb/.shosts"},
		},
		Groups:    map[string]bool{"www": true, "nope": false, "ops": true},
		Aliases:   map[string]string{"ops": "docker"},
		HomeTaken: map[string]bool{"taken": true, "free": false}, HomeUnread: map[string]error{},
		Sudoers:     map[string]string{"web": sudoersHeader + "web line\n", "link": ""},
		Foreign:     map[string]bool{"foreign": true},
		Replaceable: map[string]map[string]string{"web": {loose: sudoPathProblem(loose, env.Platform.SecurePath(), env.Platform.ShebangMax())}},
		SecurePath:  strings.Join(env.Platform.SecurePath(), ":"),
	}
	if want.Replaceable["web"][loose] == "" {
		t.Fatalf("the fixture's %s is not replaceable", loose)
	}
	if !reflect.DeepEqual(got, want) { //nolint:govet // deepequalerrors: no account of this host is unread, so no error is compared
		t.Errorf("Read = %+v\nwant   %+v", got, want)
	}
}

func TestReplaceableLeavesOutEveryCommandWhenADirectoryOfTheDropInsSecurePathIsOpen(t *testing.T) {
	f := installed()
	env := newEnv(t, f, f, t.TempDir())
	tr := newTree(t)
	closed := tr.program("closed")
	dirWith := func(name, link, to string) string {
		d := filepath.Join(filepath.Dir(tr.bin), name)
		if err := os.Mkdir(d, 0o755); err != nil { //nolint:gosec // G301: a closed directory, as a PATH directory is
			t.Fatal(err)
		}
		if err := os.Symlink(to, filepath.Join(d, link)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, row := range []struct {
		name string
		dirs []string
		want string
	}{
		{"a directory that others can write", []string{tr.bin, tr.loose}, "the drop-in's secure_path holds " + tr.loose + ", where " + tr.loose + " is world-writable"},
		{"a link in a directory to a file that others can write", []string{tr.bin, dirWith("linked", "tool", tr.file(tr.loose, "tool", "\x7fELF", 0o755))}, "world-writable"},
		{"closed directories, with a link back to one (Debian's /usr/bin/X11)", []string{tr.bin, dirWith("x11", "X11", ".")}, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := env.replaceable(linuxWant(map[string]Access{"web": {Sudo: []string{closed}}}, ""), row.dirs)
			if why := got["web"][closed]; !strings.Contains(why, row.want) || row.want == "" && why != "" {
				t.Errorf("replaceable = %q; want %q", got, row.want)
			}
		})
	}
}

func TestReadFailsWhenTheFamilyHasNoRootGroupList(t *testing.T) {
	f := installed()
	env := newEnv(t, f, f, "/etc/sudoers.d")
	w := linuxWant(map[string]Access{"web": {}}, "")
	w.Family = rootgroups.Unknown
	if got, err := env.read(context.Background(), w, Record{}); !errors.Is(err, ErrFamily) {
		t.Errorf("read = %+v, %v; want error %v", got, err, ErrFamily)
	}
}

func TestReadStillReadsAHostWhoseRootGroupsGidsCannotBeHadAndRecordsThatTheyWereNotCompared(t *testing.T) {
	for _, row := range []struct {
		name     string
		nsswitch string
		answers  map[string]string
		groups   []string
		gapIs    error
		gapNamed string
	}{
		{"a directory serves groups that the local files lack of the root list", "group: files sss\n",
			map[string]string{"getent group www": "www:x:33:\n"}, []string{"www"}, nss.ErrRead, ""},
		{"getent exits 0 and prints nothing for sudo, on a host with local files only", "group: files\n",
			map[string]string{"getent group sudo": "", "getent group www": "www:x:33:\n", "getent group ops": "ops:x:34:\n"}, []string{"www", "ops"}, nil, "sudo"},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			f.Script = answers(row.answers)
			env := newEnv(t, f, f, "/etc/sudoers.d")
			env.Host = fstest.MapFS{"etc/nsswitch.conf": {Data: []byte(row.nsswitch)}}
			got, err := env.read(context.Background(), linuxWant(map[string]Access{"web": {Groups: row.groups}}, ""), Record{})
			asked := strings.Count(f.Log(), `"getent" "group" "sudo"`)
			if err != nil || len(got.Aliases) != 0 || got.AliasGap == nil || (row.gapIs != nil && !errors.Is(got.AliasGap, row.gapIs)) ||
				!strings.Contains(got.AliasGap.Error(), row.gapNamed) || asked != 1 {
				t.Errorf("read = %+v, %v, sudo asked %d times; want no alias, 1 lookup of sudo and a gap that holds %q", got, err, asked, row.gapNamed)
			}
			for _, g := range row.groups {
				if !got.Groups[g] {
					t.Errorf("Groups[%s] is false; want true", g)
				}
			}
		})
	}
}

func TestReadComesBackUnreadForTheAccountsItCannotInspectAndStillHasTheirGroups(t *testing.T) {
	const both = "web:!:19000:::::\napi:!:19000:::::\n"
	for _, row := range []struct {
		name       string
		shadow     string
		noSSHD     bool
		idFail     bool
		malformed  bool
		unread     []string
		lockLost   []string
		groupsLost bool
	}{
		{"web has no line in the password file", "api:!:19000:::::\n", false, false, false, []string{"web"}, []string{"web"}, false},
		{"id fails for web", both, false, true, false, []string{"web"}, nil, true},
		{"the password file cannot be read", "", false, false, false, []string{"web", "api"}, []string{"web", "api"}, false},
		{"sshd's configuration cannot be read", both, true, false, false, []string{"web", "api"}, nil, false},
		{"web's passwd entry is not one", both, false, false, true, []string{"web"}, []string{"web"}, false},
		{"nothing is wrong", both, false, false, false, nil, nil, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			answer := answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
				"getent passwd web": "web:x:1001:1001::/home/web:/bin/bash\n", "id -nG web": "web\n", sshdFor("web"): sshdSays(".ssh/authorized_keys"),
				"getent passwd api": "api:x:1002:1002::/home/api:/bin/bash\n", "id -nG api": "api\n", sshdFor("api"): sshdSays(".ssh/authorized_keys"),
			})
			f.Script = func(c runner.Cmd) ([]byte, error) {
				if row.idFail && c.Name == "id" && c.Args[1] == "web" {
					return nil, runnertest.Exit{Code: 1}
				}
				if row.malformed && c.Name == "getent" && c.Args[1] == "web" {
					return []byte("web:x:1001:1001::/home/web\n"), nil
				}
				return answer(c)
			}
			env := newEnv(t, f, f, "/etc/sudoers.d")
			host := fstest.MapFS{}
			if !row.noSSHD {
				host["etc/ssh/sshd_config"] = &fstest.MapFile{}
			}
			if row.shadow != "" {
				host["etc/shadow"] = &fstest.MapFile{Data: []byte(row.shadow)}
			}
			env.Host = host
			got, err := env.read(context.Background(), linuxWant(map[string]Access{"web": {}, "api": {}}, ""), Record{})
			if err != nil {
				t.Fatalf("read = %+v, %v; want no error, since the failure is the accounts' own", got, err)
			}
			for _, name := range []string{"web", "api"} {
				a := got.Accounts[name]
				groupsGone := row.groupsLost && name == "web"
				if (a.Unread != nil) != slices.Contains(row.unread, name) || a.LockUnread != slices.Contains(row.lockLost, name) ||
					a.GroupsUnread != groupsGone || (!groupsGone && !slices.Equal(a.Groups, []string{name})) {
					t.Errorf("read: %s = %+v; want unread %v, lock unread %v, groups unread %v, and the groups that id gave when it answered",
						name, a, slices.Contains(row.unread, name), slices.Contains(row.lockLost, name), groupsGone)
				}
			}
		})
	}
}

func TestMatchWayInFindsABlockThatSshdTCannotJudgeForOneConnectionAndReadsIncludes(t *testing.T) {
	const addr = "Match Address 192.0.2.0/24\n  AuthorizedKeysFile /srv/keys/%u\n"
	for _, row := range []struct {
		name  string
		files fs.FS
		found bool
		fail  bool
	}{
		{"a block on an address that sets a key file", conf(addr), true, false},
		{"a block on a group that sets a command, in lower case with an equals sign", conf("match group=ops\n\tauthorizedkeyscommand = /bin/fetch\n"), true, false},
		{"a block on an address and a user that sets a CA", conf("Match User bob Address 192.0.2.1\n TrustedUserCAKeys /etc/ssh/ca.pub\n"), true, false},
		{"a Match User with no pattern", conf("Match User\n AuthorizedKeysFile /srv/keys/bob\n"), true, false},
		{"a block on the user alone", conf("Match User bob\n AuthorizedKeysFile /srv/keys/bob\nMatch all\n AuthorizedKeysFile none\n"), false, false},
		{"a key file outside any block", conf("AuthorizedKeysFile .ssh/authorized_keys\n"), false, false},
		{"every keyword in a block set to its off value", conf("Match Group ops\n GSSAPIAuthentication no\n KerberosAuthentication No\n HostbasedAuthentication no\n AuthorizedKeysCommand none\n AuthorizedPrincipalsFile none\n AuthorizedPrincipalsCommand none\n TrustedUserCAKeys none\n AuthorizedKeysFile none\n"), false, false},
		{"a block that sets the key file to apply's own", conf("Match Group ops\n AuthorizedKeysFile /keys/%u\n"), false, false},
		{"a block that sets the key file to /keys/%%u, which sshd reads as the file named %u", conf("Match Group ops\n AuthorizedKeysFile /keys/%%u\n"), true, false},
		{"a block that sets the key file to apply's own and another", conf("Match Group ops\n AuthorizedKeysFile /keys/%u .ssh/authorized_keys\n"), true, false},
		{"a block that sets a keyword with no value", conf("Match Group ops\n GSSAPIAuthentication\n"), true, false},
		{"another option in a block on an address", conf("Match Address 192.0.2.0/24\n X11Forwarding no\n"), false, false},
		{"a block that match all ends", conf("Match Address 192.0.2.0/24\n X11Forwarding no\nMatch all\n AuthorizedKeysFile .ssh/authorized_keys\n"), false, false},
		{"a block in an included file", conf("Include sshd_config.d/*.conf\n", "etc/ssh/sshd_config.d/50.conf", addr), true, false},
		{"a block that ends with its included file", conf("Include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\n", "etc/ssh/sshd_config.d/50.conf", "Match Address 192.0.2.0/24\n X11Forwarding no\n"), false, false},
		{"an include inside a block", conf("Match Address 192.0.2.0/24\n Include sshd_config.d/*.conf\n", "etc/ssh/sshd_config.d/50.conf", "AuthorizedKeysFile /srv/keys/%u\n"), true, false},
		{"a block on the user in a file that a block on an address includes, which holds only where both match",
			conf("Match Address 192.0.2.0/24\n Include sshd_config.d/*.conf\n", "etc/ssh/sshd_config.d/50.conf", "Match User bob\n AuthorizedKeysFile /srv/keys/%u\n"), true, false},
		{"a class that glob negates with an exclamation mark", conf("Include sshd_config.d/[!.]*.conf\n", "etc/ssh/sshd_config.d/50.conf", addr), true, false},
		{"a file that includes itself", conf("Include sshd_config\n"), false, true},
		{"no configuration", fstest.MapFS{}, false, true},
		{"a quoted keyword", conf("\"Match\" Address 192.0.2.0/24\n AuthorizedKeysFile /srv/keys/%u\n"), false, true},
		{"a quoted include path", conf("Include \"sshd_config.d/*.conf\"\n"), false, true},
		{"an include path with ..", conf("Include ../ssh/sshd_config.d/*.conf\n", "etc/ssh/sshd_config.d/50.conf", addr), false, true},
		{"an include directory that cannot be read", unreadableDir{conf("Include sshd_config.d/*.conf\n", "etc/ssh/sshd_config.d/50.conf", addr), "etc/ssh/sshd_config.d"}, false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			env := newEnv(t, f, f, "/etc/sudoers.d")
			env.Host, env.KeysDir = row.files, "/keys"
			got, err := env.matchWayIn()
			if (got != "") != row.found || (err != nil) != row.fail {
				t.Errorf("matchWayIn = %q, %v; want found %v, failure %v", got, err, row.found, row.fail)
			}
		})
	}
}

type deniedPath struct {
	fstest.MapFS
	p string
}

func (d deniedPath) Lstat(name string) (fs.FileInfo, error) {
	if d.p != "" && name == d.p {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
	}
	return d.MapFS.Lstat(name)
}

type ownedHost struct {
	deniedPath
	uids  map[string]uint32
	blind string
}

func (o ownedHost) Stat(name string) (fs.FileInfo, error) {
	if o.blind != "" && name == o.blind {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	fi, err := o.MapFS.Stat(name)
	if err != nil {
		return nil, err
	}
	return ownedInfo{fi, o.uids[name]}, nil
}

type ownedInfo struct {
	fs.FileInfo
	uid uint32
}

func (o ownedInfo) Sys() any { return &syscall.Stat_t{Uid: o.uid} }

// A key file that cannot be looked at is the account's own failure only where its holder controls the path, and the host's
// everywhere else, so a failure of a shared directory does not revoke every account.
func TestInspectJudgesAKeyFileFailureByItsPathAndNotByItsErrno(t *testing.T) {
	owner := uint32(rootownedtest.OtherUID()) //nolint:gosec // G115: a test uid fits
	for _, row := range []struct {
		name    string
		pattern string
		files   fstest.MapFS
		uids    map[string]uint32
		denied  string
		blind   string
		own     bool
	}{
		{"a file in the account's home", ".ssh/authorized_keys", fstest.MapFS{}, nil, "home/web/.ssh/authorized_keys", "", true},
		{"a file in a root-owned directory that every account shares", "/etc/ssh/authorized_keys/%u", fstest.MapFS{"etc/ssh/authorized_keys/other": {}}, nil, "etc/ssh/authorized_keys/web", "", false},
		{"a file in a directory that the account owns", "/srv/keys/%u", fstest.MapFS{"srv/keys/other": {}}, map[string]uint32{"srv/keys": owner}, "srv/keys/web", "", true},
		{"a file in a directory that anyone can write", "/srv/keys/%u", fstest.MapFS{"srv/keys": {Mode: fs.ModeDir | 0o777}, "srv/keys/other": {}}, nil, "srv/keys/web", "", true},
		{"a file under a directory that root cannot look at", "/srv/keys/%u", fstest.MapFS{"srv/keys/other": {}}, nil, "srv/keys/web", "srv/keys", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			f.Script = func(runner.Cmd) ([]byte, error) { return []byte(sshdSays(row.pattern)), nil }
			env := newEnv(t, f, f, "/etc/sudoers.d")
			env.Host = ownedHost{deniedPath{row.files, row.denied}, row.uids, row.blind}
			a := Account{UID: strconv.FormatUint(uint64(owner), 10)}
			err := env.inspect(context.Background(), &a, "web", "/home/web", survey{locks: map[string]bool{"web": true}})
			if (a.WayInUnread != nil) != row.own || (err != nil) != !row.own {
				t.Errorf("inspect = %v, WayInUnread %v; want a failure of the account's files %v and of the host %v", err, a.WayInUnread, row.own, !row.own)
			}
		})
	}
}

type unreadableDir struct {
	fstest.MapFS
	dir string
}

func (u unreadableDir) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == u.dir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrPermission}
	}
	return u.MapFS.ReadDir(name)
}

func conf(main string, others ...string) fstest.MapFS {
	host := fstest.MapFS{"etc/ssh/sshd_config": {Data: []byte(main)}}
	for i := 0; i+1 < len(others); i += 2 {
		host[others[i]] = &fstest.MapFile{Data: []byte(others[i+1])}
	}
	return host
}

func TestReadGivesEveryInspectedAccountTheMatchBlockOfSshdsConfigurationAsItsWayIn(t *testing.T) {
	f := installed()
	f.Script = answers(map[string]string{ //nolint:gosec // G101: the fake's answers, whose passwd entries hold no password
		"getent passwd web": "web:x:1001:1001::/home/web:/bin/bash\n", "id -nG web": "web\n", sshdFor("web"): sshdSays(".ssh/authorized_keys"),
	})
	env := newEnv(t, f, f, "/etc/sudoers.d")
	env.Host = conf("Match Address 192.0.2.0/24\n AuthorizedKeysFile /srv/keys/%u\n", "etc/shadow", "web:!:19000:::::\n")
	got, err := env.read(context.Background(), linuxWant(map[string]Access{"web": {}}, ""), Record{})
	if err != nil || !strings.Contains(got.Accounts["web"].WayIn, "sets authorizedkeysfile") {
		t.Errorf("Read = %+v, %v; want web's WayIn to name the Match block", got.Accounts, err)
	}
}

func TestInspectSaysWhatSshdWouldLetLogInAsAnAccountOtherThanApplysOwnKeyFileAndKeepsLookingAfterAFailure(t *testing.T) {
	const key = "ssh-ed25519 AAAA"
	plain := sshdSays(".ssh/authorized_keys")
	for _, row := range []struct {
		name   string
		out    string
		files  fstest.MapFS
		want   string
		fail   bool
		denied string
	}{
		{"apply's own key file alone", sshdSays("/keys/%u"), fstest.MapFS{"keys/web": {Data: []byte(key)}}, "", false, ""},
		{"a default file with a key", sshdSays(".ssh/authorized_keys"), fstest.MapFS{"home/web/.ssh/authorized_keys": {Data: []byte(key)}}, "/home/web/.ssh/authorized_keys", false, ""},
		{"a default file with nothing in it", sshdSays(".ssh/authorized_keys"), fstest.MapFS{"home/web/.ssh/authorized_keys": {}}, "", false, ""},
		{"a link whose target is not there", sshdSays(".ssh/authorized_keys"), fstest.MapFS{"home/web/.ssh/authorized_keys": {Mode: fs.ModeSymlink, Data: []byte("/nowhere")}}, "/home/web/.ssh/authorized_keys", false, ""},
		{"an absolute pattern with tokens", sshdSays("/srv/%u/%U/%h"), fstest.MapFS{"srv/web/1001/home/web": {Data: []byte(key)}}, "/srv/web/1001/home/web", false, ""},
		{"a key command", "authorizedkeysfile none\nauthorizedkeyscommand /usr/bin/fetch %u\n", fstest.MapFS{}, "sshd sets authorizedkeyscommand", false, ""},
		{"a principals file", plain + "authorizedprincipalsfile /etc/ssh/principals/%u\n", fstest.MapFS{}, "sshd sets authorizedprincipalsfile", false, ""},
		{"a principals command", plain + "authorizedprincipalscommand /usr/bin/principals %u\n", fstest.MapFS{}, "sshd sets authorizedprincipalscommand", false, ""},
		{"a user CA", plain + "trustedusercakeys /etc/ssh/ca.pub\n", fstest.MapFS{}, "sshd sets trustedusercakeys", false, ""},
		{"Kerberos logins", plain + "gssapiauthentication yes\n", fstest.MapFS{}, "sshd sets gssapiauthentication", false, ""},
		{"Kerberos password logins", plain + "kerberosauthentication yes\n", fstest.MapFS{}, "sshd sets kerberosauthentication", false, ""},
		{"host-based logins with a host-wide equivalence file", plain + "hostbasedauthentication yes\n", fstest.MapFS{"etc/ssh/shosts.equiv": {}}, "/etc/ssh/shosts.equiv", false, ""},
		{"host-based logins with no equivalence file", plain + "hostbasedauthentication yes\n", fstest.MapFS{}, "", false, ""},
		{"every other keyword off, with equivalence files that host-based logins would read", plain + "authorizedprincipalsfile none\ntrustedusercakeys none\ngssapiauthentication no\nkerberosauthentication no\nhostbasedauthentication no\n", fstest.MapFS{"etc/hosts.equiv": {}}, "", false, ""},
		{"no files and no command", "authorizedkeysfile none\nauthorizedkeyscommand none\n", fstest.MapFS{}, "", false, ""},
		{"output with no file list", "port 22\n", fstest.MapFS{}, "", true, ""},
		{"output with no file list, and an .shosts in the home", "port 22\n", fstest.MapFS{"home/web/.shosts": {}}, "/home/web/.shosts", true, ""},
		{"output with no file list, and a key in a default file of the home", "port 22\n", fstest.MapFS{"home/web/.ssh/authorized_keys2": {Data: []byte(key)}}, "/home/web/.ssh/authorized_keys2", true, ""},
		{"a key file that cannot be looked at", plain, fstest.MapFS{}, "", false, "home/web/.ssh/authorized_keys"},
		{"a key file that cannot be looked at, and a second that has a key", sshdSays(".ssh/authorized_keys .ssh/authorized_keys2"), fstest.MapFS{"home/web/.ssh/authorized_keys2": {Data: []byte(key)}}, "/home/web/.ssh/authorized_keys2", false, "home/web/.ssh/authorized_keys"},
		{"a key command, and a key file that cannot be looked at", plain + "authorizedkeyscommand /usr/bin/fetch %u\n", fstest.MapFS{}, "sshd sets authorizedkeyscommand", false, "home/web/.ssh/authorized_keys"},
		{"a .k5login that cannot be looked at, and an .shosts", plain, fstest.MapFS{"home/web/.shosts": {}}, "/home/web/.shosts", false, "home/web/.k5login"},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			f.Script = func(runner.Cmd) ([]byte, error) { return []byte(row.out), nil }
			env := newEnv(t, f, f, "/etc/sudoers.d")
			env.KeysDir, env.Host = "/keys", deniedPath{row.files, row.denied}
			a := Account{UID: "1001"}
			err := env.inspect(context.Background(), &a, "web", "/home/web", survey{locks: map[string]bool{"web": true}})
			if (err != nil) != row.fail || a.WayIn != row.want || (a.WayInUnread != nil) != (row.denied != "") {
				t.Errorf("inspect = %v, %+v; want WayIn %q, a failure of the host %v, and a failure of the account's files %v", err, a, row.want, row.fail, row.denied != "")
			}
		})
	}
}
