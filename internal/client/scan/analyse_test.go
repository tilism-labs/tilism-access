package scan

import (
	"slices"
	"strings"
	"testing"
)

func TestAnalyseFindsTheWaysIntoTheFakeHost(t *testing.T) {
	out, _, _ := runOnFakeHost(t, scriptOn)
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	h.Name = "web1"
	r := Analyse(h, nil, testNow)
	var ways []string
	for _, w := range r.Ways {
		ways = append(ways, w.Kind+"|"+w.Account+"|"+w.Name+"|"+w.Detail+"|"+w.Last.Short(testNow))
	}
	slices.Sort(ways)
	wantWays := []string{
		"certificate authority|any account its certificates name|ca@example.com||not used since 10 Nov",
		"cloud agent|the cloud provider|QEMU guest agent||unknown",
		"key|alice|alice@laptop||last used 10 Nov",
		"key|alice|backup@cron|runs only /usr/bin/backup|not used since 10 Nov",
		"key|root|root@admin||not used since 10 Nov",
		"remote access|any account it logs in|remote desktop (RDP) on port 3389||unknown",
		"remote access|any account the tailnet's SSH policy allows|Tailscale SSH|the tailnet's policy decides who gets in, and as which account|unknown",
	}
	if !slices.Equal(ways, wantWays) {
		t.Errorf("ways:\n got %q\nwant %q", ways, wantWays)
	}
	var local []string
	for _, f := range r.Local {
		local = append(local, f.Kind+"|"+f.Text)
	}
	slices.Sort(local)
	for _, want := range []string{"capability|/usr/local/bin/tool has the cap_setuid capability", "polkit|polkit rule /etc/polkit-1/rules.d/49-all.rules lets matching users act without a password",
		"setuid|/usr/local/bin/sneaky runs as its owner whoever starts it (setuid)",
		"setuid|" + strings.TrimSpace(forgedSetuid) + " runs as its owner whoever starts it (setuid)"} {
		if !slices.Contains(local, want) {
			t.Errorf("local findings %q lack %q", local, want)
		}
	}
	if len(local) != 4 {
		t.Errorf("local findings = %q, want only the 4 that are not the distribution's own", local)
	}
	if r.RootJudged || r.ToRoot() != 0 || !slices.Contains(unreadWhat(r), "other users' keys") {
		t.Errorf("RootJudged %v, ToRoot %d, CantRead %q", r.RootJudged, r.ToRoot(), r.CantRead)
	}
}

func unreadWhat(r HostReport) []string {
	var what []string
	for _, u := range r.CantRead {
		what = append(what, u.What)
	}
	return what
}

func TestAnalyseSaysWhatItDidNotReadAsRoot(t *testing.T) {
	h := Host{
		Name:        "web1",
		Meta:        map[string]string{"uid": "0"},
		Accounts:    []Account{{Name: "bob", AuthFiles: []KeyFile{{Path: "/home/bob/.ssh/authorized_keys", Error: "not a regular file"}}}},
		Sudoers:     []File{{Path: "/etc/sudoers", Lines: []string{"#include /etc/sudoers.extra"}}},
		Raw:         map[string][]string{"shadow": {"bob:locked"}},
		Cut:         []string{"setuid"},
		ConfigLines: []string{"permitrootlogin no"},
	}
	r := Analyse(h, nil, testNow)
	want := []string{"setuid files on other filesystems", "the files that sudoers includes", `the keys of the account "bob"`, "the listening ports", "the whole list of setuid files"}
	if got := unreadWhat(r); !slices.Equal(got, want) {
		t.Errorf("could not read %q, want %q", got, want)
	}
	if line := serverLine(r); !strings.Contains(line, "could not read "+strings.Join(want, ", ")) || strings.Contains(line, "--sudo") {
		t.Errorf("the summary line is %q, want what was not read and no advice to use --sudo", line)
	}
	page, err := HTML([]HostReport{r}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`the keys of the account &#34;bob&#34; (not a regular file)`, "No ways in were found in what could be read."} {
		if !strings.Contains(page, text) {
			t.Errorf("the page lacks %q", text)
		}
	}
}

func TestAnalyseAsksTheJudgeAboutEachWay(t *testing.T) {
	out, _, _ := runOnFakeHost(t, scriptOn)
	h, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	r := Analyse(h, func(_ *Host, w Way) string {
		if w.Account == "alice" {
			return "alice has sudo"
		}
		return ""
	}, testNow)
	if !r.RootJudged || r.ToRoot() != 2 {
		t.Errorf("RootJudged %v, ToRoot %d, want judged with the 2 keys of alice", r.RootJudged, r.ToRoot())
	}
}

func said(r HostReport) []string {
	var out []string
	for _, f := range r.Local {
		out = append(out, "local|"+f.Text)
	}
	for _, u := range r.CantRead {
		out = append(out, "unread|"+u.What+"|"+u.Why)
	}
	for _, s := range r.Settings {
		out = append(out, "setting|"+s)
	}
	for _, w := range r.Ways {
		out = append(out, "way|"+w.Kind+"|"+w.Name+"|"+w.Detail+"|"+w.Last.Short(testNow)+"|"+w.Advice)
	}
	return out
}

func TestAnalyseNeverReadsAsCleanAboutWhatItDidNotSee(t *testing.T) {
	const sshdLines = "port 22\npermitrootlogin no\npasswordauthentication no\nauthorizedkeysfile .ssh/authorized_keys\ntrustedusercakeys /etc/ssh/ca.pub\n"
	withBob := put("out/getent-passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n")
	const setuidDirs = "setuid files, file capabilities and polkit rules in directories this login cannot enter"
	const needSshdT = "unread|sshd settings that need sshd -T"
	const claims, otherSetuid = "unread|which logins really happened", "unread|setuid files on other filesystems"
	laptop, laptopFP := hostKey(t, 1, "", "alice@laptop")
	_, backupFP := hostKey(t, 2, "", "backup@cron")
	gitKey, _ := hostKey(t, 8, "", "git@forge")
	wwwKey, _ := hostKey(t, 9, "", "www@host")
	oddKey, _ := hostKey(t, 10, "", "odd@host")
	const sshdLogin = "web1 sshd[1]: Accepted publickey for alice from 192.0.2.7 port 5 ssh2: ED25519 "
	servicePasswd := put("out/getent-passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"+
		"git:x:998:998::/var/lib/git:/usr/bin/git-shell\nodd:x:00:0::/home/odd:/bin/sh\n")
	asRoot, otherMounts := put("out/uid", "0\n"), "/dev/sda1 / ext4 rw 0 0\n/dev/sda2 /home ext4 rw,relatime 0 0\ntmpfs /run tmpfs rw,nosuid,nodev 0 0\nproc /proc proc rw,nosuid 0 0\n"
	for _, c := range []struct {
		name          string
		edits         []hostEdit
		want, wantNot []string
	}{
		{"a setuid file with a standard name outside the system directories",
			[]hostEdit{put("out/find-setuid", "/usr/bin/sudo\x00/usr/lib/openssh/ssh-keysign\x00/home/alice/sudo\x00/usr/bin/x/su\x00")},
			[]string{"local|/home/alice/sudo runs as its owner", "local|/usr/bin/x/su runs as its owner"}, []string{"local|/usr/bin/sudo", "ssh-keysign"}},
		{"a file with every capability",
			[]hostEdit{put("out/getcap", "/usr/bin/ping cap_net_raw=ep\n/usr/local/bin/shell =ep\n/opt/all all=ep\n/opt/raw cap_sys_rawio=ep\n")},
			[]string{"local|/usr/local/bin/shell has every capability", "local|/opt/all has every capability", "local|/opt/raw has the cap_sys_rawio capability"},
			[]string{"ping"}},
		{"a scan that is not root cannot list some directories", nil, []string{"unread|" + setuidDirs}, nil},
		{"a scan as root can", []hostEdit{put("out/uid", "0\n")}, nil, []string{"unread|" + setuidDirs}},
		{"a command and a certificate authority that a Match block gives another account",
			[]hostEdit{withBob, put("out/sshd-user-bob", sshdLines+"authorizedkeyscommand /usr/local/bin/fetchkeys\ntrustedusercakeys /etc/ssh/bob-ca.pub\n")},
			[]string{"way|command that hands out keys|/usr/local/bin/fetchkeys|only for the accounts bob|", "unread|the certificate authority file"}, nil},
		{"settings that need sshd -T, with a Match block in the config files",
			[]hostEdit{drop("out/sshd-user"), put("files/etc/ssh/sshd_config", "PermitRootLogin no\nMatch User bob\n  TrustedUserCAKeys /x\n")},
			[]string{needSshdT}, nil},
		{"settings that need sshd -T, with a sshd_config that this login cannot read",
			[]hostEdit{drop("out/sshd-user"), put("files/etc/ssh/sshd_config", "")}, []string{needSshdT}, nil},
		{"settings that need sshd -T, when sshd -T gave only an error",
			[]hostEdit{put("out/sshd-user", "error: could not load host key\nError loading config\n"), put("files/etc/ssh/sshd_config", "")}, []string{needSshdT}, nil},
		{"settings that need sshd -T, with no Match block", []hostEdit{drop("out/sshd-user")}, nil, []string{needSshdT}},
		{"a login digest that was cut", []hostEdit{put("out/journalctl", manyLogins(3000))},
			[]string{"way|key|alice@laptop||unknown|Keep it"}, []string{"Remove this key", "not used since"}},
		{"netstat's local address, in the field before ss's",
			[]hostEdit{missing("ss"), put("out/netstat", "Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address Foreign Address State PID/Program name\n"+
				"tcp 0 0 0.0.0.0:3390 0.0.0.0:* LISTEN 2/xrdp\nudp 0 0 0.0.0.0:5353 0.0.0.0:* 7/avahi-daemon\n")},
			[]string{"way|remote access|remote desktop (RDP) on port 3390|"}, []string{"unread|the listening ports"}},
		{"a host with neither ss nor netstat", []hostEdit{missing("ss", "netstat")}, []string{"unread|the listening ports"}, nil},
		{"cloud agents by the clipped process name and by the service name",
			[]hostEdit{put("out/ps", "sshd\ngoogle_guest_ag\namazon-ssm-agen\n"), put("out/systemctl", "walinuxagent.service loaded active running Azure Linux Agent\n")},
			[]string{"way|cloud agent|Google guest agent|", "way|cloud agent|AWS Systems Manager agent|", "way|cloud agent|Azure Linux agent|"}, nil},
		{"root login yes while password login is off", []hostEdit{put("out/sshd-user", "port 22\npermitrootlogin yes\npasswordauthentication no\n")}, nil, []string{"setting|root login"}},
		{"root login yes while password login is on", []hostEdit{put("out/sshd-user", "port 22\npermitrootlogin yes\npasswordauthentication yes\n")},
			[]string{"setting|root login with a password is on", "setting|password login is on"}, nil},
		{"logins that only a log file, which any account can write, holds",
			[]hostEdit{put("out/journalctl", ""), put("files/var/log/auth.log", "2026-11-10T10:00:00+0000 "+sshdLogin+laptopFP+"\n")},
			[]string{claims + "|the only login log is a file that any account on the server can write to", "way|key|alice@laptop||last used 10 Nov"}, nil},
		{"a forged line in a log file, beside a journal that was read",
			[]hostEdit{put("files/var/log/auth.log", "2026-11-15T10:00:00+0000 "+sshdLogin+backupFP+"\n")},
			[]string{"way|key|backup@cron|runs only /usr/bin/backup|not used since 10 Nov"}, []string{claims, "last used 15 Nov"}},
		{"accounts with a real shell, a nologin shell and a uid that the old filter dropped, and 1 with a leading zero in its uid",
			[]hostEdit{servicePasswd, put("files/var/lib/git/.ssh/authorized_keys", gitKey+"\n"), put("files/var/www/.ssh/authorized_keys", wwwKey+"\n"),
				put("files/home/odd/.ssh/authorized_keys", oddKey+"\n")},
			[]string{"way|key|git@forge", "way|key|www@host"}, []string{"odd@host"}},
		{"a key file that a cat refusal precedes, which the account can write too", []hostEdit{put("files/home/alice/.ssh/authorized_keys", "cat: x: Permission denied\n"+laptop+"\n")},
			[]string{"way|key|alice@laptop", `unread|the keys of the account "alice"`}, nil},
		{"a read that timeout killed on Linux", []hostEdit{asRoot, put("times-out-after-probe", "")}, []string{`unread|the keys of the account "alice"`}, nil},
		{"a read that timeout killed on FreeBSD", []hostEdit{asRoot, put("out/uname-s", "FreeBSD\n"), put("times-out-after-probe", "")},
			[]string{`unread|the keys of the account "alice"`}, nil},
		{"a filesystem that allows setuid files and the walk did not enter", []hostEdit{put("files/proc/self/mounts", otherMounts)},
			[]string{otherSetuid + `|the scan looks for them only on the root filesystem, and these others allow setuid files: "/home"`}, []string{`"/run"`, `"/proc"`}},
		{"a mount list that only mount -p gives, with tabs between its fields",
			[]hostEdit{drop("files/proc/self/mounts"), put("out/mount-p", "/dev/ada0p2\t/\tufs\trw\t1 1\n/dev/ada1p1\t/data\tufs\trw\t2 2\n")}, []string{otherSetuid + "|", `"/data"`}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			out, _, _ := runOnFakeHost(t, scriptOn, c.edits...)
			h, err := Parse(out)
			if err != nil {
				t.Fatal(err)
			}
			got := said(Analyse(h, nil, testNow))
			has := func(text string) bool {
				return slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, text) })
			}
			for _, w := range c.want {
				if !has(w) {
					t.Errorf("%s: the report lacks %q in\n%q", c.name, w, got)
				}
			}
			for _, w := range c.wantNot {
				if has(w) {
					t.Errorf("%s: the report holds %q in\n%q", c.name, w, got)
				}
			}
		})
	}
}

func TestSummaryAndPageSayNothingOfRootWhenNoServerWasRead(t *testing.T) {
	reports := []HostReport{{Name: "web1", Skipped: "ssh failed"}}
	page, err := HTML(reports, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"summary": Summary(reports, "", testNow), "page": page} {
		if strings.Contains(text, "to root") || !strings.Contains(text, "No server could be read.") {
			t.Errorf("the %s says %q, want that no server could be read and nothing about root", name, text)
		}
	}
}
