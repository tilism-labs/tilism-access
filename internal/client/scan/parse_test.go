package scan

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseReadsWhatTheCollectorPrintsOnTheFakeHost(t *testing.T) {
	out, _, _ := runOnFakeHost(t, scriptOn)
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Accounts) != 3 || h.Accounts[0].Name != "root" || h.Meta["user"] != "alice" || h.Meta["uid"] != "1000" || h.Meta["os"] != "Linux" {
		t.Fatalf("accounts %+v, meta %v", h.Accounts, h.Meta)
	}
	alice := h.Accounts[1]
	if !slices.Equal(alice.Groups, []string{"alice", "sudo"}) || !slices.Equal(alice.GIDs, []string{"1000", "27"}) || alice.SSHD["permitrootlogin"] != "no" {
		t.Errorf("alice: groups %q, gids %q, sshd %v", alice.Groups, alice.GIDs, alice.SSHD)
	}
	if len(alice.AuthFiles) != 1 || len(alice.AuthFiles[0].Keys) != 2 || !slices.Contains(alice.AuthFiles[0].Keys[1].Options, "no-pty") {
		t.Fatalf("alice's authorized_keys: %+v", alice.AuthFiles)
	}
	if got := alice.AuthFiles[0].Unparsed; !slices.Equal(got, []int{1}) || slices.ContainsFunc(h.Raw["procs"], func(l string) bool { return strings.Contains(l, "ssh-ed25519") }) {
		t.Errorf("alice's unparsed lines %v, procs %q: a file wrote a head line", got, h.Raw["procs"])
	}
	if root := h.Accounts[0]; len(root.AuthFiles) != 1 || len(root.AuthFiles[0].Keys) != 1 || len(alice.SSHD) == 0 {
		t.Errorf("root's authorized_keys %+v, alice's sshd settings %v: a file with no final newline swallowed the next head", root.AuthFiles, alice.SSHD)
	}
	if len(h.Polkit) != 1 || h.Polkit[0].Path != "/etc/polkit-1/rules.d/49-all.rules" || !slices.Contains(h.Polkit[0].Lines, "#file /usr/share/polkit-1/rules.d/forged") {
		t.Errorf("polkit rules %+v, want the 1 file with its own text", h.Polkit)
	}
	if len(h.CAFiles["/etc/ssh/ca.pub"].Keys) != 1 || !slices.Equal(h.Raw["shadow"], []string{"root:locked", "alice:hash"}) || len(h.Cut) != 0 {
		t.Errorf("CA files %+v, shadow %q, cut sections %q", h.CAFiles, h.Raw["shadow"], h.Cut)
	}
	if !slices.ContainsFunc(h.RootRuns, func(r RootRun) bool { return r.Kind == "unit" && r.Path == "/etc/systemd/system/backup.service" }) ||
		!slices.Contains(h.Raw["rootrun-stat"], "755|0|0|/opt/backup/run.sh") || !slices.Contains(h.Raw["rootrun-stat"], "755|0|0|/opt") {
		t.Errorf("the facts of the judge are missing: root runs %+v, stat %q", h.RootRuns, h.Raw["rootrun-stat"])
	}
	if !slices.Equal(h.Raw["setuid"], []string{"/usr/bin/sudo", "/usr/local/bin/sneaky", forgedSetuid}) || len(h.RootRuns) != 3 {
		t.Errorf("setuid names %q, root runs %+v: want the 3 names, the last whole, and only the fake host's 3 root runs", h.Raw["setuid"], h.RootRuns)
	}
	if !slices.Contains(h.Raw["rootrun-stat"], "755|0|0|relative.service") {
		t.Errorf("stat lines %q lack the path with no slash", h.Raw["rootrun-stat"])
	}
}

func TestParseReadsSudoersAndDoasByTheirOwnComments(t *testing.T) {
	out, _, _ := runOnFakeHost(t, scriptOn)
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	want := []File{
		{"/etc/sudoers", []string{"#1000 ALL=(ALL) ALL", "#includedir /etc/sudoers.d", "#include /etc/sudoers.extra", "alice ALL=(ALL) NOPASSWD: ALL"}},
		{"/etc/doas.conf", []string{"permit nopass alice"}},
	}
	if !reflect.DeepEqual(h.Sudoers, want) {
		t.Errorf("sudoers files %+v, want %+v", h.Sudoers, want)
	}
	if got := h.UnreadIncludes(); !slices.Equal(got, []string{"/etc/sudoers.extra"}) {
		t.Errorf("unread includes %q, want only the file that was not sent", got)
	}
}

func TestParseKeepsAKeyFileThatWasNotReadAsAnError(t *testing.T) {
	second, _ := hostKey(t, 6, "", "root@second")
	passwd := "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n" //nolint:gosec // G101: made-up fixture text
	fifoPath := "/home/alice/.ssh/authorized_keys2"
	out, calls, _ := runOnFakeHost(t, scriptOn, drop("out/sshd-user"), put("out/getent-passwd", passwd), put("files/root/.ssh/authorized_keys2", second),
		fifo("files"+fifoPath), put("denied/home/bob/.ssh/authorized_keys", ""))
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	type state struct {
		path string
		keys int
		err  bool
	}
	got := map[string][]state{}
	for _, a := range h.Accounts {
		for _, f := range a.AuthFiles {
			got[a.Name] = append(got[a.Name], state{f.Path, len(f.Keys), f.Error != ""})
		}
	}
	want := map[string][]state{
		"root":  {{"/root/.ssh/authorized_keys", 1, false}, {"/root/.ssh/authorized_keys2", 1, false}},
		"alice": {{"/home/alice/.ssh/authorized_keys", 2, false}, {fifoPath, 0, true}},
		"bob":   {{"/home/bob/.ssh/authorized_keys", 0, true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("key files %+v, want %+v", got, want)
	}
	if catted(calls, fifoPath) {
		t.Errorf("the collector ran cat on the FIFO %s", fifoPath)
	}
}

type keyFileState struct {
	keys int
	err  string
}

func keyFilesOf(t *testing.T, out string) map[string]keyFileState {
	t.Helper()
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]keyFileState{}
	for _, a := range h.Accounts {
		for _, f := range a.AuthFiles {
			got[f.Path] = keyFileState{len(f.Keys), f.Error}
		}
	}
	return got
}

func TestCollectorReadsNoKeyFileThroughALinkOrOfSizeZero(t *testing.T) {
	kmsgKey, _ := hostKey(t, 7, "", "kmsg@host")
	passwd := "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n" //nolint:gosec // G101: made-up fixture text
	out, calls, _ := runOnFakeHost(t, scriptOn, put("out/getent-passwd", passwd), put("files/proc/kmsg", kmsgKey+"\n"),
		put("files/root/.ssh/authorized_keys", ""),
		drop("files/home/alice/.ssh/authorized_keys"), link("files/home/alice/.ssh/authorized_keys", "files/proc/kmsg"),
		put("files/home/bob/.real-ssh/authorized_keys", kmsgKey+"\n"), link("files/home/bob/.ssh", "files/home/bob/.real-ssh"))
	got := keyFilesOf(t, out)
	if want := (keyFileState{}); got["/root/.ssh/authorized_keys"] != want {
		t.Errorf("root's empty key file is %+v, want the file with no keys and no error", got["/root/.ssh/authorized_keys"])
	}
	for _, path := range []string{"/home/alice/.ssh/authorized_keys", "/home/bob/.ssh/authorized_keys"} {
		if s := got[path]; s.keys != 0 || !strings.Contains(s.err, "link") {
			t.Errorf("%s is %+v, want no keys and an error that names the link", path, s)
		}
	}
	for _, path := range []string{"/root/.ssh/authorized_keys", "/home/alice/.ssh/authorized_keys", "/home/bob/.ssh/authorized_keys"} {
		if catted(calls, path) {
			t.Errorf("the collector ran cat on %s", path)
		}
	}
}

func TestCollectorReadsNoKeyFileThatItCannotTestForLinks(t *testing.T) {
	key, _ := hostKey(t, 7, "", "alice@host")
	for _, c := range []struct {
		name, setting, path string
		edits               []hostEdit
		read                bool
	}{
		{"1 level", "keys", "/home/alice/keys", []hostEdit{put("files/home/alice/keys", key+"\n")}, true},
		{"8 levels", "a/b/c/d/e/f/g/keys", "/home/alice/a/b/c/d/e/f/g/keys", []hostEdit{put("files/home/alice/a/b/c/d/e/f/g/keys", key+"\n")}, true},
		{"9 levels", "a/b/c/d/e/f/g/h/keys", "/home/alice/a/b/c/d/e/f/g/h/keys", []hostEdit{put("files/home/alice/a/b/c/d/e/f/g/h/keys", key+"\n")}, false},
		{"a file that %u names, which is a link", "/etc/ssh/keys/%u", "/etc/ssh/keys/alice",
			[]hostEdit{put("files/proc/kmsg", key+"\n"), link("files/etc/ssh/keys/alice", "files/proc/kmsg")}, false},
	} {
		out, calls, _ := runOnFakeHost(t, scriptOn, append(c.edits, put("out/sshd-user", "authorizedkeysfile "+c.setting+"\n"))...)
		if got := keyFilesOf(t, out)[c.path]; c.read != (got == (keyFileState{keys: 1})) || c.read != catted(calls, c.path) {
			t.Errorf("%s: the key file is %+v and cat ran %v, want a read only when %v", c.name, got, catted(calls, c.path), c.read)
		}
	}
}

func TestCollectorReadsAnAccountsKeyFileAsThatAccountWhenRoot(t *testing.T) {
	const aliceFile, rootFile = "/home/alice/.ssh/authorized_keys", "/root/.ssh/authorized_keys"
	asRoot, freebsd := put("out/uid", "0\n"), put("out/uname-s", "FreeBSD\n")
	setpriv := []string{"timeout", "5", "setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--", "cat", "--", aliceFile}
	chroot := []string{"timeout", "5", "chroot", "-u", "1000", "-g", "1000", "-G", "1000", "/", "cat", "--", aliceFile}
	for _, c := range []struct {
		name    string
		edits   []hostEdit
		ran     []string
		never   []string
		bare    bool
		notRead bool
	}{
		{"setpriv on Linux", []hostEdit{asRoot}, setpriv, []string{"chroot"}, false, false},
		{"chroot with -G on FreeBSD", []hostEdit{asRoot, freebsd}, chroot, []string{"setpriv"}, false, false},
		{"Linux where setpriv is not installed", []hostEdit{asRoot, missing("setpriv")}, nil, []string{"chroot"}, false, true},
		{"FreeBSD where chroot is not installed", []hostEdit{asRoot, freebsd, missing("chroot")}, nil, []string{"setpriv"}, false, true},
		{"a platform that is neither", []hostEdit{asRoot, put("out/uname-s", "SunOS\n")}, nil, []string{"setpriv", "chroot"}, false, true},
		{"a scan as alice", nil, nil, nil, true, false},
	} {
		out, calls, stderr := runOnFakeHost(t, scriptOn, c.edits...)
		got := keyFilesOf(t, out)[aliceFile]
		switch {
		case strings.Contains(stderr, "shim refused") || strings.Contains(stderr, "not found"):
			t.Errorf("%s: the collector ran a command that the host fails: %s", c.name, stderr)
		case catted(calls, aliceFile) != c.bare:
			t.Errorf("%s: a bare cat of alice's file ran: %v, want %v", c.name, catted(calls, aliceFile), c.bare)
		case c.ran != nil && !ranWords(calls, c.ran...):
			t.Errorf("%s: the collector did not run %q", c.name, c.ran)
		case slices.ContainsFunc(calls, func(r call) bool { return slices.Contains(c.never, r.name) }):
			t.Errorf("%s: the collector ran a tool of %q, which is not this platform's", c.name, c.never)
		case c.notRead && (got.keys != 0 || !strings.Contains(got.err, "setpriv on Linux")):
			t.Errorf("%s: alice's file is %+v, want no keys and the error that says the platform's tool did not read it", c.name, got)
		case !c.notRead && (got.keys != 2 || got.err != ""):
			t.Errorf("%s: alice's file is %+v, want its 2 keys", c.name, got)
		case !catted(calls, rootFile):
			t.Errorf("%s: root's own file was not read by cat", c.name)
		case c.bare && slices.ContainsFunc(calls, func(r call) bool { return r.name == "timeout" }):
			t.Errorf("%s: a scan as another user ran timeout", c.name)
		}
	}
}

// FreeBSD chroot takes a name of digits for a uid, so a scan as root passes the uid to -u. An account named 0 with uid 1005
// is then opened as 1005, and never as root.
func TestCollectorOpensAnAccountNamedWithDigitsByItsUid(t *testing.T) {
	const file = "/home/zero/.ssh/authorized_keys"
	key, _ := hostKey(t, 8, "", "zero@host")
	passwd := "root:x:0:0::/root:/bin/bash\n0:x:1005:1005::/home/zero:/bin/bash\n" //nolint:gosec // G101: made-up fixture text
	out, calls, _ := runOnFakeHost(t, scriptOn, put("out/uid", "0\n"), put("out/uname-s", "FreeBSD\n"), put("out/getent-passwd", passwd),
		put("files"+file, key+"\n"))
	if got := keyFilesOf(t, out)[file]; got != (keyFileState{keys: 1}) {
		t.Errorf("the file of the account named 0 is %+v, want its 1 key", got)
	}
	if want := []string{"timeout", "5", "chroot", "-u", "1005", "-g", "1005", "-G", "1005", "/", "cat", "--", file}; !ranWords(calls, want...) {
		t.Errorf("the collector did not run %q", want)
	}
	if byName := slices.ContainsFunc(calls, func(c call) bool { return c.name == "chroot" && c.args[1].text != "1005" }); byName {
		t.Error("the collector ran chroot with a user that is not the account's uid")
	}
}

func TestCollectorSendsWhatALinkInARootDirectoryNames(t *testing.T) {
	hasRun := func(h Host, kind, path, real string) bool {
		return slices.ContainsFunc(h.RootRuns, func(r RootRun) bool { return r.Kind == kind && r.Path == path && r.Real == real })
	}
	hasLine := func(files []File, path, line string) bool {
		return slices.ContainsFunc(files, func(f File) bool { return f.Path == path && slices.Contains(f.Lines, line) })
	}
	for _, c := range []struct {
		name  string
		edits []hostEdit
		sent  func(h Host) bool
	}{
		{"a script of cron.daily that is a link", []hostEdit{put("files/opt/job/run.sh", "#!/bin/sh\n"), link("files/etc/cron.daily/job", "files/opt/job/run.sh")},
			func(h Host) bool {
				return hasRun(h, "script", "/etc/cron.daily/job", "/opt/job/run.sh") && slices.Contains(h.Raw["rootrun-stat"], "755|0|0|/opt/job/run.sh")
			}},
		{"a cron file that is a link", []hostEdit{put("files/opt/job/crontab", "0 * * * * root /opt/job/run.sh\n"), link("files/etc/cron.d/nightly", "files/opt/job/crontab")},
			func(h Host) bool {
				return hasRun(h, "cron", "/etc/cron.d/nightly", "/opt/job/crontab") &&
					slices.ContainsFunc(h.RootRuns, func(r RootRun) bool {
						return r.Path == "/etc/cron.d/nightly" && slices.Contains(r.Lines, "0 * * * * root /opt/job/run.sh")
					})
			}},
		{"a sudoers.d file that is a link", []hostEdit{put("files/opt/job/rules", "bob ALL=(ALL) NOPASSWD: ALL\n"), link("files/etc/sudoers.d/extra", "files/opt/job/rules")},
			func(h Host) bool { return hasLine(h.Sudoers, "/etc/sudoers.d/extra", "bob ALL=(ALL) NOPASSWD: ALL") }},
		{"a sshd_config.d file that is a link", []hostEdit{put("files/opt/job/sshd.conf", "PasswordAuthentication yes\n"), link("files/etc/ssh/sshd_config.d/10-x.conf", "files/opt/job/sshd.conf")},
			func(h Host) bool { return slices.Contains(h.ConfigLines, "PasswordAuthentication yes") }},
		{"a polkit rule that is a link", []hostEdit{put("files/opt/job/x.rules", "return polkit.Result.YES;\n"), link("files/etc/polkit-1/rules.d/50-x.rules", "files/opt/job/x.rules")},
			func(h Host) bool {
				return hasLine(h.Polkit, "/etc/polkit-1/rules.d/50-x.rules", "return polkit.Result.YES;")
			}},
		{"a path in a unit's text that is a link to an account's directory",
			[]hostEdit{put("files/etc/systemd/system/backup.service", "[Service]\nExecStart=/usr/local/bin/tool\n"), put("files/home/alice/bin/tool", "#!/bin/sh\n"),
				link("files/usr/local/bin/tool", "files/home/alice/bin/tool")},
			func(h Host) bool {
				return slices.Contains(h.Raw["rootrun-stat"], "755|0|0|/home/alice/bin/tool") && slices.Contains(h.Raw["rootrun-stat"], "755|0|0|/home/alice/bin")
			}},
	} {
		out, _, stderr := runOnFakeHost(t, scriptOn, c.edits...)
		h, err := Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		if !c.sent(h) || strings.Contains(stderr, "shim refused") {
			t.Errorf("%s: the collector did not send it: root runs %+v, sudoers %+v, config %q, polkit %+v, stat %q, stderr %q",
				c.name, h.RootRuns, h.Sudoers, h.ConfigLines, h.Polkit, h.Raw["rootrun-stat"], stderr)
		}
	}
}

func TestCollectorReadsAUIDZeroAccountsKeysOnlyDirectlyInARootOnlySSHDirectory(t *testing.T) {
	const adminFile, rootFile, bigFile = "/home/admin/.ssh/authorized_keys", "/root/.ssh/authorized_keys", "/home/big/.ssh/authorized_keys"
	key, _ := hostKey(t, 8, "", "admin@host")
	passwd := put("out/getent-passwd", "root:x:0:0::/root:/bin/bash\nadmin:x:0:0::/home/admin:/bin/bash\n")
	asRoot, adminKey := put("out/uid", "0\n"), put("files"+adminFile, key+"\n")
	keysFile := func(setting string) hostEdit {
		return put("out/sshd-user", "port 22\npermitrootlogin no\npasswordauthentication no\nauthorizedkeysfile "+setting+"\n")
	}
	for _, c := range []struct {
		name       string
		edits      []hostEdit
		file       string
		read, bare bool
	}{
		{"another uid 0 account's home", []hostEdit{asRoot, passwd, adminKey}, adminFile, false, false},
		{"a /root that other accounts can write", []hostEdit{asRoot, passwd, put("stat/root", "777|0|0|/root\n")}, rootFile, false, false},
		{"a /root/.ssh that other accounts can write", []hostEdit{asRoot, passwd, put("stat/root/.ssh", "777|0|0|/root/.ssh\n")}, rootFile, false, false},
		{"root's file directly in a root-only .ssh", []hostEdit{asRoot, passwd}, rootFile, true, true},
		{"a uid 0 account whose home is /, which spells its path //.ssh", []hostEdit{asRoot, put("out/getent-passwd", "toor:x:0:0::/:/bin/sh\n"),
			put("files/.ssh/authorized_keys", key+"\n")}, "//.ssh/authorized_keys", true, true},
		{"an absolute AuthorizedKeysFile outside the home", []hostEdit{asRoot, passwd, adminKey, keysFile("/home/admin/.ssh/authorized_keys")}, adminFile, false, false},
		{"a file below a subdirectory of .ssh", []hostEdit{asRoot, passwd, keysFile(".ssh/keys.d/authorized_keys"), put("files/root/.ssh/keys.d/authorized_keys", key+"\n")},
			"/root/.ssh/keys.d/authorized_keys", false, false},
		{"an account with uid 4294967295", []hostEdit{asRoot, put("files"+bigFile, key+"\n"),
			put("out/getent-passwd", "big:x:4294967295:4294967295::/home/big:/bin/bash\n")}, bigFile, false, false},
		{"an account with gid 4294967295", []hostEdit{asRoot, put("files"+bigFile, key+"\n"),
			put("out/getent-passwd", "big:x:1001:4294967295::/home/big:/bin/bash\n")}, bigFile, false, false},
		{"a uid 0 account's home, in a scan that is not root", []hostEdit{passwd, adminKey}, adminFile, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			out, calls, _ := runOnFakeHost(t, scriptOn, c.edits...)
			got := keyFilesOf(t, out)[c.file]
			switch {
			case c.read != (got.keys == 1 && got.err == ""):
				t.Errorf("%s: %s is %+v, want it read: %v", c.name, c.file, got, c.read)
			case !c.read && !strings.Contains(got.err, "uid 0"):
				t.Errorf("%s: %s is %+v, want the error of a uid 0 account's file that is not read", c.name, c.file, got)
			case catted(calls, c.file) != c.bare:
				t.Errorf("%s: a bare cat of %s ran: %v, want %v", c.name, c.file, catted(calls, c.file), c.bare)
			case slices.ContainsFunc(calls, func(r call) bool { return r.name == "setpriv" || r.name == "chroot" }):
				t.Errorf("%s: the collector ran setpriv or chroot, and no account here may be dropped to", c.name)
			}
		})
	}
}

func TestParseMarksAKeyFileAndALoginDigestThatPassTheirSize(t *testing.T) {
	key, _ := hostKey(t, 7, "", "padded@host")
	for _, c := range []struct {
		name  string
		edit  hostEdit
		kind  string
		isCut bool
	}{
		{"a key file of exactly its size", put("files/home/alice/.ssh/authorized_keys", strings.Repeat("#", 199999)+"\n"), "authfile", false},
		{"a key file with a key after its size", put("files/home/alice/.ssh/authorized_keys", strings.Repeat("#", 200000)+"\n"+key+"\n"), "authfile", true},
		{"a digest of exactly its size", put("out/journalctl", manyLogins(2999)), "authlog", false},
		{"a digest with 1 line more", put("out/journalctl", manyLogins(3000)), "authlog", true},
		{"a file digest with 1 line more", put("files/var/log/auth.log", manyLogins(3000)), "authlog-file", true},
	} {
		out, _, _ := runOnFakeHost(t, scriptOn, c.edit)
		h, err := Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(h.Cut, c.kind); got != c.isCut {
			t.Errorf("%s: cut sections %q, want %s cut: %v", c.name, h.Cut, c.kind, c.isCut)
		}
		if c.kind == "authfile" && h.Accounts[1].AuthFiles[0].Cut != c.isCut {
			t.Errorf("%s: alice's key file %+v, want its own record cut: %v", c.name, h.Accounts[1].AuthFiles[0], c.isCut)
		}
	}
}

func TestParseMarksASectionThatReachedItsCap(t *testing.T) {
	var procs strings.Builder
	for i := range 600 {
		fmt.Fprintf(&procs, "proc%d\n", i)
	}
	out, _, _ := runOnFakeHost(t, scriptOn,
		put("out/find-setuid", strings.Repeat("/usr/bin/x\x00", 6000)),
		put("out/getcap", strings.Repeat("/usr/bin/ping cap_net_raw=ep\n", 300)),
		put("out/ss", strings.Repeat("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", 300)),
		put("out/ps", procs.String()),
		put("files/proc/self/mounts", strings.Repeat("tmpfs /m tmpfs rw 0 0\n", 501)))
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"setuid", "caps", "listening", "procs", "mounts"}; !slices.Equal(h.Cut, want) {
		t.Errorf("cut sections %q, want %q", h.Cut, want)
	}
}

func TestParseKeyFileKeepsAKeyWhoseCommentLooksLikeAnError(t *testing.T) {
	line, fp := hostKey(t, 4, "", "Permission denied")
	f := parseKeyFile("/home/bob/.ssh/authorized_keys", []string{line})
	if len(f.Keys) != 1 || f.Keys[0].Fingerprint != fp || f.Error != "" {
		t.Errorf("parseKeyFile = %+v, want the 1 key and no error", f)
	}
	if f := parseKeyFile("/home/carol/.ssh/authorized_keys", []string{"cat: /home/carol/.ssh/authorized_keys: Permission denied"}); f.Error == "" {
		t.Error("the reader's own refusal was not taken as an error")
	}
}

func TestParseRefusesOutputThatIsNotWhole(t *testing.T) {
	for _, raw := range []string{"", "=== meta uid\n 30 0a\n", "=== meta uid\n 30 0a\n=== end\n=== passwd\n", "=== meta uid\nuid=0\n=== end\n", " 30\n=== end\n"} {
		if _, err := Parse(raw); !errors.Is(err, ErrBadOutput) {
			t.Errorf("Parse(%q) = %v, want ErrBadOutput", raw, err)
		}
	}
}
