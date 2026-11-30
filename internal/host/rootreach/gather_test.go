package rootreach

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// rootowned judges the fixtures as a host's, so they live in a trusted root.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// acct is an account of the fake host. Its uid is the test user's plus off, so that the files the test writes are the
// account's own for off 0 and out of reach for the others.
type acct struct {
	name         string
	off          int
	groups, gids string
	sudo         string
}

type tree struct {
	files map[string]string
	modes map[string]os.FileMode
	links map[string]string
	fifos []string
}

var sources = platform.RootSources{
	UnitDirs: []string{"/etc/systemd/system", "/usr/lib/systemd/system"}, DropInDirs: []string{"/etc/systemd/system", "/usr/lib/systemd/system"},
	Crontabs: []string{"/etc/crontab", "/etc/cron.d"}, RootCrontabs: []string{"/var/spool/cron/crontabs/root"},
	Anacrontabs: []string{"/etc/anacrontab"}, ScriptDirs: []string{"/etc/cron.daily"}, CommandPath: []string{"/usr/local/bin"},
	Sockets: []string{"/run/docker.sock"}, Doas: []string{"/etc/doas.conf"},
}

func uidOf(off int) string { return strconv.Itoa(os.Getuid() + off) }

const (
	stockSSH = `[Unit]
Description=OpenBSD Secure Shell server
Documentation=man:sshd(8) man:sshd_config(5)
After=network.target nss-user-lookup.target auditd.service
ConditionPathExists=!/etc/ssh/sshd_not_to_be_run

[Service]
EnvironmentFile=-/etc/default/ssh
ExecStartPre=/usr/sbin/sshd -t
ExecStart=/usr/sbin/sshd -D $SSHD_OPTS
ExecReload=/usr/sbin/sshd -t
ExecReload=/bin/kill -HUP $MAINPID
KillMode=process
Restart=on-failure
RestartPreventExitStatus=255
Type=notify
RuntimeDirectory=sshd
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
Alias=sshd.service
`
	stockGetty = `[Service]
ExecStart=-/usr/sbin/agetty --noreset --noclear --issue-file=/etc/issue:/etc/issue.d:/run/issue.d:/usr/lib/issue.d - ${TERM}
Type=idle
Restart=always
RestartSec=0
UtmpIdentifier=%I
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/%I
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
IgnoreSIGPIPE=no
SendSIGHUP=yes
ImportCredential=tty.virtual.%I.agetty.*:agetty.
ImportCredential=tty.virtual.%I.login.*:login.
ImportCredential=agetty.*
ImportCredential=login.*
ImportCredential=shell.*

# Unset locale for the console getty since the console has problems
# displaying some internationalized messages.
UnsetEnvironment=LANG LANGUAGE LC_CTYPE LC_NUMERIC LC_TIME LC_COLLATE LC_MONETARY LC_MESSAGES LC_PAPER LC_NAME LC_ADDRESS LC_TELEPHONE LC_MEASUREMENT LC_IDENTIFICATION

[Install]
WantedBy=getty.target
DefaultInstance=tty1
`
	stockXFSScrub = `[Service]
Type=oneshot
Environment=SERVICE_MODE=1
ExecStart=/usr/sbin/xfs_scrub -b -o autofsck -M /tmp/scrub/ %f
SyslogIdentifier=%N
IOSchedulingClass=idle
CPUSchedulingPolicy=idle
CPUAccounting=true
Nice=19
Slice=system-xfs_scrub.slice
RestrictRealtime=true
DynamicUser=true
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=true
BindPaths=%f:/tmp/scrub:norbind
InaccessiblePaths=-/etc/projects
PrivateNetwork=true
ProtectHostname=true
RestrictAddressFamilies=none
IPAddressDeny=any
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectControlGroups=true
ProtectProc=invisible
RestrictNamespaces=true
ProcSubset=pid
LockPersonality=true
MemoryDenyWriteExecute=true
PrivateMounts=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallFilter=~@resources
SystemCallFilter=~@mount
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_RAWIO
AmbientCapabilities=CAP_SYS_ADMIN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_RAWIO
NoNewPrivileges=true
UMask=7777
ProtectClock=true
DevicePolicy=closed
DeviceAllow=block-*
`
)

// host builds tr under a temporary root and gives an Env over it whose commands answer for accounts. A command that the
// script lacks exits with 2, which getent means by "not there".
func host(t *testing.T, accounts []acct, tr tree) (Env, *runnertest.Fake) {
	t.Helper()
	root := t.TempDir()
	mkdir := func(p string) {
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range tr.files {
		p := filepath.Join(root, name)
		mkdir(filepath.Dir(p))
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range tr.links {
		p := filepath.Join(root, name)
		mkdir(filepath.Dir(p))
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range tr.fifos {
		p := filepath.Join(root, name)
		mkdir(filepath.Dir(p))
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, mode := range tr.modes {
		p := filepath.Join(root, name)
		if _, err := os.Lstat(p); err != nil {
			mkdir(p)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	line := func(a acct) string { return a.name + ":x:" + uidOf(a.off) + ":1000::/home/" + a.name + ":/bin/sh\n" }
	script := map[string]string{ //nolint:gosec // G101: "passwd" is the getent database, and no value here is a credential
		"getent passwd":       "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n",
		"getent passwd root":  "root:x:0:0::/root:/bin/sh\n",
		"getent group docker": "docker:x:999:web\n",
		"getent group ops":    "ops:x:" + strconv.Itoa(os.Getgid()) + ":\n",
		// containers has docker's gid under a name that no family lists
		"getent group containers": "containers:x:999:\n",
	}
	for _, a := range accounts {
		script["getent passwd"] += line(a)
		script["getent passwd "+a.name] = line(a)
		script["id -nG "+a.name] = a.groups + "\n"
		script["id -G "+a.name] = a.gids + "\n"
		script["sudo -n -l -U "+a.name] = a.sudo
	}
	run := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
		cmd := strings.Join(append([]string{c.Name}, c.Args...), " ")
		out, ok := script[cmd]
		switch {
		case !ok:
			return nil, runnertest.Exit{Code: 2}
		case c.Name == "sudo" && out == "":
			return []byte("User x is not allowed to run sudo on host.\n"), runnertest.Exit{Code: 1}
		}
		return []byte(out), nil
	}}
	return Env{Runner: run, Root: root, Family: rootgroups.Linux, Sources: sources}, run
}

func reasons(t *testing.T, e Env, users []string, roles RoleSudo) (map[string]string, []string) {
	t.Helper()
	res, err := e.Scan(context.Background(), users, roles)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range res.Seeds {
		got[s.Account] = s.Reason
	}
	return got, res.Dangers
}

func TestScanFindsTheAccountsThatReachRootByTheHostAndSkipsTheRest(t *testing.T) {
	const all = "User x may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n"
	const asWeb = "User x may run the following commands on host:\n    (web) NOPASSWD: /bin/ls\n"
	// sockman alone holds the gid of the files' group, which may write the socket; the other gids are apart from it
	gid := func(off int) string { return strconv.Itoa(os.Getgid() + off) }
	e, _ := host(t, []acct{
		{"dev", 0, "dev", gid(10), ""},
		{"ops", 1, "ops", gid(11), ""},
		{"web", 2, "web docker", gid(10) + " 999", ""},
		{"tech", 3, "tech", gid(12), ""},
		{"sudoer", 4, "sudoer", gid(13), all},
		{"deploy", 5, "deploy", gid(14), asWeb},
		{"sockman", 6, "sockman", gid(0), ""},
		{"alias", 7, "alias ops", gid(16) + " 999", ""},
	}, tree{files: map[string]string{"etc/doas.conf": "permit nopass tech\n", "run/docker.sock": ""}, modes: map[string]os.FileMode{"run/docker.sock": 0o660}})
	users := []string{"web", "dev", "ops", "ghost", "tech", "sudoer", "deploy", "sockman", "web", "alias"}
	got, dangers := reasons(t, e, users, RoleSudo{"deploy": {"web": {"/bin/ls"}}})
	want := map[string]string{
		"alias":   `it is in a group that has the gid of docker, which reaches root`,
		"deploy":  `role "deploy" runs commands as "web", which reaches root`,
		"dev":     `it can change "/usr/local/bin"`,
		"sockman": `it can write the socket "/run/docker.sock"`,
		"sudoer":  `it has the sudo rule "(ALL) NOPASSWD: ALL"`,
		"tech":    `doas lets it run as root by "permit nopass tech"`,
		"web":     `it is in group "docker", which reaches root`,
	}
	if len(got) != len(want) || len(dangers) != 0 {
		t.Errorf("Scan = %q, dangers %q; want %d seeds and no danger", got, dangers, len(want))
	}
	for account, reason := range want {
		if !strings.Contains(got[account], reason) {
			t.Errorf("%s: reason %q, want one with %q", account, got[account], reason)
		}
	}
}

func TestScanFindsAPathThatRootRunsAndTheAccountCanChange(t *testing.T) {
	const unit = "etc/systemd/system/app.service"
	asApp := "[Service]\nUser=app\nExecStart=/opt/app/run\n"
	for _, row := range []struct {
		name string
		tr   tree
		want string
	}{
		{"a host where only root's files are", tree{files: map[string]string{unit: "[Service]\nExecStart=/opt/app/run\n"}}, ""},
		{"a unit directory", tree{modes: map[string]os.FileMode{"etc/systemd/system": 0o777}}, `"/etc/systemd/system"`},
		{"a unit's own drop-in directory", tree{files: map[string]string{unit: asApp}, modes: map[string]os.FileMode{unit + ".d": 0o777}}, `app.service.d`},
		{"a drop-in", tree{files: map[string]string{unit: asApp, unit + ".d/x.conf": ""}, modes: map[string]os.FileMode{unit + ".d/x.conf": 0o666}}, `x.conf`},
		{"a type's drop-in directory", tree{modes: map[string]os.FileMode{"etc/systemd/system/service.d": 0o777}}, `service.d`},
		{"the program of a drop-in's Exec line", tree{
			files: map[string]string{unit: "[Service]\n", unit + ".d/x.conf": "[Service]\nExecStart=/opt/d/run\n"},
			modes: map[string]os.FileMode{"opt/d": 0o777},
		}, `"/opt/d/run"`},
		{"a program of a unit whose drop-in sets User=root", tree{
			files: map[string]string{unit: "[Service]\nUser=app\nExecStart=/opt/u/run\n", unit + ".d/x.conf": "[Service]\nUser=root\n"},
			modes: map[string]os.FileMode{"opt/u": 0o777},
		}, `"/opt/u/run"`},
		{"the target of a unit that is a link", tree{
			files: map[string]string{"opt/l/app.service": asApp}, links: map[string]string{unit: "../../../opt/l/app.service"},
			modes: map[string]os.FileMode{"opt/l": 0o777},
		}, `/opt/l is world-writable`},
		{"a masked unit, which is a link to /dev/null", tree{
			files: map[string]string{"dev/null": ""}, links: map[string]string{unit: os.DevNull}, modes: map[string]os.FileMode{"dev/null": 0o666},
		}, ""},
		{"the file of a unit that runs as another user", tree{files: map[string]string{unit: asApp}, modes: map[string]os.FileMode{unit: 0o666}}, `app.service`},
		{"a + line of a unit that runs as another user", tree{
			files: map[string]string{unit: asApp + "ExecStartPre=+/opt/p/migrate\n"}, modes: map[string]os.FileMode{"opt/p": 0o777},
		}, `"/opt/p/migrate"`},
		{"a unit whose User= is a specifier that the scan cannot resolve, which could be root", tree{
			files: map[string]string{unit: "[Service]\nUser=%H\nExecStart=/opt/i/run\n"}, modes: map[string]os.FileMode{"opt/i": 0o777},
		}, `"/opt/i/run"`},
		{"a unit whose drop-in resets User=", tree{
			files: map[string]string{unit: "[Service]\nUser=app\nExecStart=/opt/r/run\n", unit + ".d/x.conf": "[Service]\nUser=\n"},
			modes: map[string]os.FileMode{"opt/r": 0o777},
		}, `"/opt/r/run"`},
		{"a unit that runs as an alias of root", tree{
			files: map[string]string{unit: "[Service]\nUser=toor\nExecStart=/opt/t/run\n"}, modes: map[string]os.FileMode{"opt/t": 0o777},
		}, `"/opt/t/run"`},
		{"a later word of an Exec line that is a file in a directory the account can write", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/usr/bin/java -jar /opt/s/app.jar\n", "opt/s/app.jar": ""}, modes: map[string]os.FileMode{"opt/s": 0o777},
		}, `"/opt/s/app.jar"`},
		{"a regular file that is the argument of a root command", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/backup /opt/a/list.txt\n", "opt/a/list.txt": ""},
			modes: map[string]os.FileMode{"opt/a/list.txt": 0o666},
		}, `"/opt/a/list.txt"`},
		{"a directory that is the argument of a root command, as in find /tmp -delete", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/find /tmp -delete\n"}, modes: map[string]os.FileMode{"tmp": 0o777 | os.ModeSticky},
		}, ""},
		{"a relative script of an interpreter, from WorkingDirectory", tree{
			files: map[string]string{unit: "[Service]\nWorkingDirectory=/opt/w\nExecStart=/usr/bin/python3 main.py\n", "opt/w/main.py": ""},
			modes: map[string]os.FileMode{"opt/w/main.py": 0o666},
		}, `"/opt/w/main.py"`},
		{"an EnvironmentFile", tree{
			files: map[string]string{unit: "[Service]\nEnvironmentFile=-/etc/default/app\n", "etc/default/app": ""},
			modes: map[string]os.FileMode{"etc/default/app": 0o666},
		}, `"/etc/default/app"`},
		{"a socket unit's program", tree{
			files: map[string]string{"etc/systemd/system/app.socket": "[Socket]\nExecStartPre=/opt/k/run\n"}, modes: map[string]os.FileMode{"opt/k": 0o777},
		}, `"/opt/k/run"`},
		{"a script directory", tree{modes: map[string]os.FileMode{"etc/cron.daily": 0o777}}, `"/etc/cron.daily"`},
		{"a script of a script directory", tree{files: map[string]string{"etc/cron.daily/job": ""}, modes: map[string]os.FileMode{"etc/cron.daily/job": 0o666}}, `"/etc/cron.daily/job"`},
		{"root's crontab that is not there yet", tree{modes: map[string]os.FileMode{"var/spool/cron/crontabs": 0o777}}, `"/var/spool/cron/crontabs/root"`},
		{"a later word of a root cron line", tree{
			files: map[string]string{"etc/cron.d/job": "* * * * * root /usr/bin/nice /opt/c/run.sh\n", "opt/c/run.sh": ""}, modes: map[string]os.FileMode{"opt/c": 0o777},
		}, `"/opt/c/run.sh"`},
		{"a cron line of an alias of root", tree{
			files: map[string]string{"etc/crontab": "@daily toor /opt/a/run\n"}, modes: map[string]os.FileMode{"opt/a": 0o777},
		}, `"/opt/a/run"`},
		{"an anacron job", tree{
			files: map[string]string{"etc/anacrontab": "SHELL=/bin/sh\n1 5 daily /opt/n/run\n"}, modes: map[string]os.FileMode{"opt/n": 0o777},
		}, `"/opt/n/run"`},
		{"a directory of a crontab's PATH", tree{
			files: map[string]string{"etc/crontab": "PATH=/opt/bin:/usr/bin\n"}, modes: map[string]os.FileMode{"opt/bin": 0o777},
		}, `"/opt/bin"`},
		{"output sent to /dev/null", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/true > /dev/null\n", "dev/null": ""}, modes: map[string]os.FileMode{"dev/null": 0o666},
		}, ""},
		{"a directory of the default PATH", tree{modes: map[string]os.FileMode{"usr/local/bin": 0o777}}, `"/usr/local/bin"`},
		{"a command after && in a cron line, which is not there yet", tree{
			files: map[string]string{"etc/crontab": "* * * * * root [ -x /opt/s/x ] && /opt/s/x\n"}, modes: map[string]os.FileMode{"opt/s": 0o777},
		}, `"/opt/s/x"`},
		{"a file that only a test names, since a test runs nothing", tree{
			files: map[string]string{"etc/crontab": "* * * * * root [ -f /opt/t/f ]\n", "opt/t/f": ""}, modes: map[string]os.FileMode{"opt/t/f": 0o666},
		}, ""},
		{"a program with a redirection after it and no blank between", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /opt/g/run.sh>/dev/null 2>&1\n", "opt/g/run.sh": ""}, modes: map[string]os.FileMode{"opt/g/run.sh": 0o666},
		}, `"/opt/g/run.sh"`},
		{"the target of a redirection, as an argument", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/true > /opt/o/out.log\n", "opt/o/out.log": ""}, modes: map[string]os.FileMode{"opt/o/out.log": 0o666},
		}, `"/opt/o/out.log"`},
		{"the directory that cd goes to", tree{
			files: map[string]string{"etc/crontab": "* * * * * root cd /opt/cd && true\n"}, modes: map[string]os.FileMode{"opt/cd": 0o777},
		}, `"/opt/cd"`},
		{"a relative command after cd, from the directory it went to", tree{
			files: map[string]string{"etc/crontab": "* * * * * root cd /opt/w2 && ./backup.sh\n", "opt/w2/backup.sh": ""}, modes: map[string]os.FileMode{"opt/w2/backup.sh": 0o666},
		}, `"/opt/w2/./backup.sh"`},
		{"a relative command of a cron line, from its user's home", tree{
			files: map[string]string{"etc/crontab": "* * * * * root bin/job\n", "root/bin/job": ""}, modes: map[string]os.FileMode{"root/bin/job": 0o666},
		}, `"/root/bin/job"`},
		{"the command that a wrapper runs, after its options and its lock file", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/flock -n /run/lock/x /opt/f/run\n"},
			modes: map[string]os.FileMode{"opt/f": 0o777, "run/lock": 0o777 | os.ModeSticky},
		}, `"/opt/f/run"`},
		{"a command of an Exec line's sh -c string", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/bin/sh -c \"/usr/bin/true; /opt/h/run\"\n"}, modes: map[string]os.FileMode{"opt/h": 0o777},
		}, `"/opt/h/run"`},
		{"a directory that an interpreter's option loads code from", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/perl -I /opt/pl /usr/local/bin/job.pl\n"}, modes: map[string]os.FileMode{"opt/pl": 0o777},
		}, `"/opt/pl"`},
		{"a directory glued to an interpreter's option", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/perl -I/opt/pg /usr/local/bin/job.pl\n"}, modes: map[string]os.FileMode{"opt/pg": 0o777},
		}, `"/opt/pg"`},
		{"a file directly in a later element of a class path", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/java -cp /usr/share/java:/opt/cp -jar /usr/share/app.jar\n", "opt/cp/x.jar": ""},
			modes: map[string]os.FileMode{"opt/cp/x.jar": 0o666},
		}, `"/opt/cp/x.jar"`},
		{"a file of the directory that run-parts runs", tree{
			files: map[string]string{"etc/crontab": "* * * * * root run-parts /opt/rp\n", "opt/rp/job": ""}, modes: map[string]os.FileMode{"opt/rp/job": 0o666},
		}, `"/opt/rp/job"`},
		{"the directory that chroot goes into", tree{
			files: map[string]string{"etc/crontab": "* * * * * root chroot /opt/ch /bin/x\n"}, modes: map[string]os.FileMode{"opt/ch": 0o777},
		}, `"/opt/ch"`},
		{"a command named without a directory, as found on the PATH", tree{
			files: map[string]string{"etc/crontab": "* * * * * root certbot renew\n", "usr/local/bin/certbot": ""}, modes: map[string]os.FileMode{"usr/local/bin/certbot": 0o666},
		}, `"/usr/local/bin/certbot"`},
		{"a systemd specifier that names a fixed directory", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/usr/bin/python3 %S/app/main.py\n", "var/lib/app/main.py": ""}, modes: map[string]os.FileMode{"var/lib/app/main.py": 0o666},
		}, `"/var/lib/app/main.py"`},
		{"the home of the unit's user, %h", tree{
			files: map[string]string{unit: "[Service]\nExecStart=%h/bin/run\n"}, modes: map[string]os.FileMode{"root/bin": 0o777},
		}, `"/root/bin/run"`},
		{"a command in a command substitution", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /usr/bin/logger x$(/opt/cs/status)\n"}, modes: map[string]os.FileMode{"opt/cs": 0o777},
		}, `"/opt/cs/status"`},
		{"the literal directory before an expansion in a program", tree{
			files: map[string]string{"etc/crontab": "* * * * * root /opt/e/$X/run\n"}, modes: map[string]os.FileMode{"opt/e": 0o777},
		}, `"/opt/e"`},
		{"a library that Environment= preloads", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=LD_PRELOAD=/opt/l/x.so\nExecStart=/usr/bin/true\n"}, modes: map[string]os.FileMode{"opt/l": 0o777},
		}, `"/opt/l/x.so"`},
		{"a module path that an EnvironmentFile sets", tree{
			files: map[string]string{unit: "[Service]\nEnvironmentFile=/etc/default/app\nExecStart=/usr/bin/python3 -m app\n", "etc/default/app": "PYTHONPATH=/opt/py\n"},
			modes: map[string]os.FileMode{"opt/py": 0o777},
		}, `"/opt/py"`},
		{"a file directly in the source of a BindPaths=", tree{
			files: map[string]string{unit: "[Service]\nBindPaths=/opt/b:/srv\nExecStart=/usr/bin/true\n", "opt/b/x": ""}, modes: map[string]os.FileMode{"opt/b/x": 0o666},
		}, `"/opt/b/x"`},
		{"what a mount unit mounts", tree{
			files: map[string]string{"etc/systemd/system/srv.mount": "[Mount]\nWhat=/opt/img/disk.img\nWhere=/srv\n"}, modes: map[string]os.FileMode{"opt/img": 0o777},
		}, `"/opt/img/disk.img"`},
		{"the SHELL of a crontab", tree{files: map[string]string{"etc/crontab": "SHELL=/opt/sh/bash\n"}, modes: map[string]os.FileMode{"opt/sh": 0o777}}, `"/opt/sh/bash"`},
		{"a program of a unit whose prefix drop-in sets User=root", tree{
			files: map[string]string{"etc/systemd/system/app-web.service": "[Service]\nUser=app\nExecStart=/opt/pw/run\n", "etc/systemd/system/app-.service.d/x.conf": "[Service]\nUser=root\n"},
			modes: map[string]os.FileMode{"opt/pw": 0o777},
		}, `"/opt/pw/run"`},
		{"a program of an instance's drop-in, which no unit file has", tree{
			files: map[string]string{"etc/systemd/system/app@x.service.d/x.conf": "[Service]\nExecStart=/opt/in/run\n"}, modes: map[string]os.FileMode{"opt/in": 0o777},
		}, `"/opt/in/run"`},
		{"an ExecStartPre= that PermissionsStartOnly= runs as root, whatever a drop-in after it says", tree{
			files: map[string]string{unit: asApp + "PermissionsStartOnly=yes\nExecStartPre=/opt/ps/migrate\n", unit + ".d/x.conf": "[Service]\nPermissionsStartOnly=no\n"},
			modes: map[string]os.FileMode{"opt/ps": 0o777},
		}, `"/opt/ps/migrate"`},
		{"a script on an Exec line's continued line", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/usr/bin/python3 \\\n    /opt/cont/main.py\n", "opt/cont/main.py": ""}, modes: map[string]os.FileMode{"opt/cont/main.py": 0o666},
		}, `"/opt/cont/main.py"`},
		{"a dot-dot after a link in a command, which the kernel takes from the link's target", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/opt/link/../run\n"}, links: map[string]string{"opt/link": "../srv/real"},
			modes: map[string]os.FileMode{"srv": 0o777, "srv/real": 0o755},
		}, `"/opt/link/../run"`},
		{"the stock ssh.service, whose arguments are expansions", tree{files: map[string]string{"etc/systemd/system/ssh.service": stockSSH}}, ""},
		{"the stock getty@.service, enabled for tty1", tree{
			files: map[string]string{"etc/systemd/system/getty@.service": stockGetty},
			links: map[string]string{"etc/systemd/system/getty.target.wants/getty@tty1.service": "../getty@.service"},
		}, ""},
		{"a bare command on ExecSearchPath=", tree{
			files: map[string]string{unit: "[Service]\nExecSearchPath=/opt/esp\nExecStart=job\n", "opt/esp/job": ""}, modes: map[string]os.FileMode{"opt/esp/job": 0o666},
		}, `"/opt/esp/job"`},
		{"a .wants directory, whose links start units", tree{modes: map[string]os.FileMode{"etc/systemd/system/multi-user.target.wants": 0o777}}, `multi-user.target.wants`},
		{"a template's program, for the instance that a link enables", tree{
			files: map[string]string{"etc/systemd/system/app@.service": "[Service]\nExecStart=/srv/%i/bin/start\n"},
			links: map[string]string{"etc/systemd/system/multi-user.target.wants/app@web.service": "../app@.service"},
			modes: map[string]os.FileMode{"srv/web": 0o777},
		}, `"/srv/web/bin/start"`},
		{"a template that a link enables, which runs only as its instance", tree{
			files: map[string]string{"etc/systemd/system/app@.service": "[Service]\nWorkingDirectory=/srv/%i\nExecStart=/usr/bin/true\n"},
			links: map[string]string{"etc/systemd/system/multi-user.target.wants/app@web.service": "../app@.service"},
		}, ""},
		{"a template that no link enables, by the literal directory before its %i", tree{
			files: map[string]string{"etc/systemd/system/app@.service": "[Service]\nExecStart=/srv/%i/run\n"}, modes: map[string]os.FileMode{"srv": 0o777},
		}, `"/srv"`},
		{"a file directly in a directory of PYTHONPATH", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=PYTHONPATH=/opt/pl\nExecStart=/usr/bin/python3 -m app\n", "opt/pl/app.py": ""},
			modes: map[string]os.FileMode{"opt/pl/app.py": 0o666},
		}, `"/opt/pl/app.py"`},
		{"the program that chroot runs, inside its tree", tree{
			files: map[string]string{"etc/crontab": "* * * * * root chroot /opt/ch2 /bin/x\n", "opt/ch2/bin/x": ""}, modes: map[string]os.FileMode{"opt/ch2/bin/x": 0o666},
		}, `"/opt/ch2/bin/x"`},
		{"the program of a unit with RootDirectory=, inside its tree", tree{
			files: map[string]string{unit: "[Service]\nRootDirectory=/opt/rd\nExecStart=/bin/run\n", "opt/rd/bin/run": ""}, modes: map[string]os.FileMode{"opt/rd/bin/run": 0o666},
		}, `"/opt/rd/bin/run"`},
		{"a bare command after a PATH= in front of it", tree{
			files: map[string]string{"etc/crontab": "* * * * * root PATH=/opt/pp:$PATH job\n", "opt/pp/job": ""}, modes: map[string]os.FileMode{"opt/pp/job": 0o666},
		}, `"/opt/pp/job"`},
		{"a bare command after export PATH=", tree{
			files: map[string]string{"etc/crontab": "* * * * * root export PATH=/opt/xp; job\n", "opt/xp/job": ""}, modes: map[string]os.FileMode{"opt/xp/job": 0o666},
		}, `"/opt/xp/job"`},
		{"a bare command after env PATH=", tree{
			files: map[string]string{"etc/crontab": "* * * * * root env PATH=/opt/ev job\n", "opt/ev/job": ""}, modes: map[string]os.FileMode{"opt/ev/job": 0o666},
		}, `"/opt/ev/job"`},
		{"a bare command of a sh -c line, on the unit's Environment=PATH=", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=PATH=/opt/ep\nExecStart=/bin/sh -c job\n", "opt/ep/job": ""}, modes: map[string]os.FileMode{"opt/ep/job": 0o666},
		}, `"/opt/ep/job"`},
		{"a program of a unit whose supplementary group reaches root", tree{
			files: map[string]string{unit: "[Service]\nUser=app\nSupplementaryGroups=adm docker\nExecStart=/opt/sg/run\n"}, modes: map[string]os.FileMode{"opt/sg": 0o777},
		}, `"/opt/sg/run"`},
		{"a program of a unit whose ambient capabilities are root's", tree{
			files: map[string]string{unit: "[Service]\nUser=app\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE\nExecStart=/opt/ac/run\n"},
			modes: map[string]os.FileMode{"opt/ac": 0o777},
		}, `"/opt/ac/run"`},
		{"a relative script from WorkingDirectory=, after an Exec line that went elsewhere", tree{
			files: map[string]string{unit: "[Service]\nWorkingDirectory=/opt/cw\nExecStartPre=/bin/sh -c 'cd /var && true'\nExecStart=/usr/bin/python3 main.py\n", "opt/cw/main.py": ""},
			modes: map[string]os.FileMode{"opt/cw/main.py": 0o666},
		}, `"/opt/cw/main.py"`},
		{"a relative command after a sh -c that went elsewhere", tree{
			files: map[string]string{"etc/crontab": "* * * * * root sh -c 'cd /opt'; ./job.sh\n", "root/job.sh": ""}, modes: map[string]os.FileMode{"root/job.sh": 0o666},
		}, `"/root/./job.sh"`},
		{"a relative command after a subshell that went elsewhere", tree{
			files: map[string]string{"etc/crontab": "* * * * * root (cd /opt && true); ./run.sh\n", "root/run.sh": ""}, modes: map[string]os.FileMode{"root/run.sh": 0o666},
		}, `"/root/./run.sh"`},
		{"a relative command after cd -P", tree{
			files: map[string]string{"etc/crontab": "* * * * * root cd -P /opt/cp && ./run\n", "opt/cp/run": ""}, modes: map[string]os.FileMode{"opt/cp/run": 0o666},
		}, `"/opt/cp/./run"`},
		{"the command of su's -c, after its user", tree{
			files: map[string]string{"etc/crontab": "* * * * * root su root -c /opt/su1/run\n"}, modes: map[string]os.FileMode{"opt/su1": 0o777},
		}, `"/opt/su1/run"`},
		{"the command of su's -c, after its - and its user", tree{
			files: map[string]string{"etc/crontab": "* * * * * root su - root -c /opt/su2/run\n"}, modes: map[string]os.FileMode{"opt/su2": 0o777},
		}, `"/opt/su2/run"`},
		{"the command of FreeBSD's su, after the login class of a -c", tree{
			files: map[string]string{"etc/crontab": "* * * * * root su -c staff root -c /opt/su3/run\n"}, modes: map[string]os.FileMode{"opt/su3": 0o777},
		}, `"/opt/su3/run"`},
		{"the command that runuser -u runs", tree{
			files: map[string]string{"etc/crontab": "* * * * * root runuser -u app -- /opt/ru/run\n"}, modes: map[string]os.FileMode{"opt/ru": 0o777},
		}, `"/opt/ru/run"`},
		{"a file of the directory that busybox's run-parts runs", tree{
			files: map[string]string{"etc/crontab": "* * * * * root busybox run-parts /opt/bb\n", "opt/bb/job": ""}, modes: map[string]os.FileMode{"opt/bb/job": 0o666},
		}, `"/opt/bb/job"`},
		{"a command that eval runs", tree{
			files: map[string]string{"etc/crontab": "* * * * * root eval \"/opt/evl/run\"\n"}, modes: map[string]os.FileMode{"opt/evl": 0o777},
		}, `"/opt/evl/run"`},
		{"the command that FreeBSD's lockf runs, after its lock file", tree{
			files: map[string]string{"etc/crontab": "* * * * * root lockf -t 0 /var/run/x.lock /opt/lk/run\n"}, modes: map[string]os.FileMode{"opt/lk": 0o777},
		}, `"/opt/lk/run"`},
		{"an agent that JAVA_TOOL_OPTIONS loads", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=JAVA_TOOL_OPTIONS=-javaagent:/opt/ja/agent.jar\nExecStart=/usr/bin/java -jar /usr/share/app.jar\n"},
			modes: map[string]os.FileMode{"opt/ja": 0o777},
		}, `"/opt/ja/agent.jar"`},
		{"a program after a $'...' assignment", tree{
			files: map[string]string{"etc/crontab": "* * * * * root IFS=$'\\n'; /opt/ds/run.sh\n", "opt/ds/run.sh": ""}, modes: map[string]os.FileMode{"opt/ds/run.sh": 0o666},
		}, `"/opt/ds/run.sh"`},
		{"a preload after a blank in an EnvironmentFile value", tree{
			files: map[string]string{unit: "[Service]\nEnvironmentFile=/etc/default/app2\nExecStart=/usr/bin/true\n", "etc/default/app2": "LD_PRELOAD=/usr/lib/libjemalloc.so.2 /opt/ef/hook.so\n"},
			modes: map[string]os.FileMode{"opt/ef": 0o777},
		}, `"/opt/ef/hook.so"`},
		{"a + command after a lone ; of an Exec line", tree{
			files: map[string]string{unit: asApp + "ExecStartPre=/bin/mkdir -p /run/app ; +/opt/sc/fix\n"}, modes: map[string]os.FileMode{"opt/sc": 0o777},
		}, `"/opt/sc/fix"`},
		{"a command from the home of the cron line's user, by ~", tree{
			files: map[string]string{"etc/crontab": "* * * * * root ~/bin/job\n", "root/bin/job": ""}, modes: map[string]os.FileMode{"root/bin/job": 0o666},
		}, `"/root/bin/job"`},
		{"a relative command in a brace group, from the cd before it", tree{
			files: map[string]string{"etc/crontab": "* * * * * root { cd /opt/app; ./run.sh; }\n", "opt/app/run.sh": ""}, modes: map[string]os.FileMode{"opt/app/run.sh": 0o666},
		}, `"/opt/app/./run.sh"`},
		{"a relative command after then, from the cd of the if", tree{
			files: map[string]string{"etc/crontab": "* * * * * root if cd /opt/app; then ./run.sh; fi\n", "opt/app/run.sh": ""}, modes: map[string]os.FileMode{"opt/app/run.sh": 0o666},
		}, `"/opt/app/./run.sh"`},
		{"a relative command after a cd of an if's then, whose else goes elsewhere", tree{
			files: map[string]string{"etc/crontab": "* * * * * root if [ -d /opt/n1 ]; then cd /opt/n1; else cd /opt/n2; fi; ./run.sh\n", "opt/n1/run.sh": ""},
			modes: map[string]os.FileMode{"opt/n1/run.sh": 0o666},
		}, `"/opt/n1/./run.sh"`},
		{"a relative command after a cd that a cd after || follows", tree{
			files: map[string]string{"etc/crontab": "* * * * * root cd /opt/o1 || cd /opt/o2; ./run.sh\n", "opt/o1/run.sh": ""},
			modes: map[string]os.FileMode{"opt/o1/run.sh": 0o666},
		}, `"/opt/o1/./run.sh"`},
		{"a relative command after a cd that an eval after || follows", tree{
			files: map[string]string{"etc/crontab": "* * * * * root cd /opt/v1 || eval 'cd /opt/v2'; ./run.sh\n", "opt/v1/run.sh": ""},
			modes: map[string]os.FileMode{"opt/v1/run.sh": 0o666},
		}, `"/opt/v1/./run.sh"`},
		{"a program inside a RootDirectory= tree, by an absolute link that the tree holds", tree{
			files: map[string]string{unit: "[Service]\nRootDirectory=/opt/rt\nExecStart=/usr/bin/app\n", "opt/rt/srv/app/bin/app": ""},
			links: map[string]string{"opt/rt/usr/bin/app": "/srv/app/bin/app"}, modes: map[string]os.FileMode{"opt/rt/srv/app/bin/app": 0o666},
		}, `/opt/rt/srv/app/bin/app is world-writable`},
		{"a program inside a RootDirectory= tree, by a link whose dot-dot would climb above the tree", tree{
			files: map[string]string{unit: "[Service]\nRootDirectory=/opt/rt\nExecStart=/usr/bin/app\n", "opt/rt/srv/app/bin/app": ""},
			links: map[string]string{"opt/rt/usr/bin/app": "../../../../srv/app/bin/app"}, modes: map[string]os.FileMode{"opt/rt/srv/app/bin/app": 0o666},
		}, `/opt/rt/srv/app/bin/app is world-writable`},
		{"the stock xfs_scrub@.service, a template that no link enables", tree{files: map[string]string{"etc/systemd/system/xfs_scrub@.service": stockXFSScrub}}, ""},
		{"a template's %f, for the instance that a link enables", tree{
			files: map[string]string{"etc/systemd/system/app@.service": "[Service]\nExecStart=%f/run\n"},
			links: map[string]string{"etc/systemd/system/multi-user.target.wants/app@srv-fw.service": "../app@.service"},
			modes: map[string]os.FileMode{"srv/fw": 0o777},
		}, `"/srv/fw/run"`},
		{"a script with no directory that . reads into a root shell, from the line's directory", tree{
			files: map[string]string{"etc/crontab": "* * * * * root . env.sh; true\n", "root/env.sh": ""}, modes: map[string]os.FileMode{"root/env.sh": 0o666},
		}, `"/root/env.sh"`},
		{"a root crontab line and a PATH= line after the line of another user", tree{
			files: map[string]string{"etc/crontab": "* * * * * ops true\nPATH=/opt/p\n* * * * * root run\n"},
			modes: map[string]os.FileMode{"opt/p": 0o777},
		}, `"/opt/p"`},
		{"the program of a unit whose drop-in empties RootDirectory=", tree{
			files: map[string]string{unit: "[Service]\nRootDirectory=/srv/t\nExecStart=/opt/rd/run\n", unit + ".d/x.conf": "[Service]\nRootDirectory=\n"},
			modes: map[string]os.FileMode{"opt/rd": 0o777},
		}, `"/opt/rd/run"`},
		{"a unit whose /etc drop-in sets RootDirectory= after a /usr/lib drop-in of an earlier name empties it", tree{
			files: map[string]string{
				unit:                      "[Service]\nExecStart=/opt/rd/run\n",
				unit + ".d/override.conf": "[Service]\nRootDirectory=/srv/t\n",
				"usr/lib/systemd/system/app.service.d/50-vendor.conf": "[Service]\nRootDirectory=\n",
			},
			modes: map[string]os.FileMode{"opt/rd": 0o777},
		}, ""},
		{"a unit whose /etc and /usr/lib drop-ins of 1 name share a basename, which the /etc one replaces", tree{
			files: map[string]string{
				unit:               "[Service]\nExecStart=/opt/rd/run\n",
				unit + ".d/x.conf": "[Service]\nRootDirectory=/srv/t\n",
				"usr/lib/systemd/system/app.service.d/x.conf": "[Service]\nRootDirectory=\n",
			},
			modes: map[string]os.FileMode{"opt/rd": 0o777},
		}, ""},
		{"a type's drop-in sets RootDirectory= and a unit's of the same basename empties it", tree{
			files: map[string]string{
				unit:                                  "[Service]\nExecStart=/opt/rd/run\n",
				"etc/systemd/system/service.d/x.conf": "[Service]\nRootDirectory=/srv/t\n",
				"usr/lib/systemd/system/app.service.d/x.conf": "[Service]\nRootDirectory=\n",
				"srv/t/opt/rd/run": "",
			},
			modes: map[string]os.FileMode{"srv/t/opt/rd/run": 0o666},
		}, `/srv/t/opt/rd/run is world-writable`},
		{"a unit's drop-in sets RootDirectory= and a type's of the same basename empties it", tree{
			files: map[string]string{
				unit: "[Service]\nExecStart=/opt/rd/run\n",
				"usr/lib/systemd/system/app.service.d/x.conf": "[Service]\nRootDirectory=/srv/t\n",
				"etc/systemd/system/service.d/x.conf":         "[Service]\nRootDirectory=\n",
				"srv/t/opt/rd/run":                            "",
			},
			modes: map[string]os.FileMode{"srv/t/opt/rd/run": 0o666},
		}, `/srv/t/opt/rd/run is world-writable`},
		{"a script with no directory that . reads into a root shell, from the PATH", tree{
			files: map[string]string{"etc/crontab": "* * * * * root . env.sh; true\n", "usr/local/bin/env.sh": ""},
			modes: map[string]os.FileMode{"usr/local/bin/env.sh": 0o666},
		}, `"/usr/local/bin/env.sh"`},
		{"a module directory that NODE_PATH names in a unit's Environment=", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=NODE_PATH=/opt/n\nExecStart=/usr/bin/true\n"}, modes: map[string]os.FileMode{"opt/n": 0o777},
		}, `"/opt/n"`},
		{"a module directory that RUBYOPT's -I names, written without its - and with its value apart", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=\"RUBYOPT=I /opt/rb\"\nExecStart=/usr/bin/true\n"}, modes: map[string]os.FileMode{"opt/rb": 0o777},
		}, `"/opt/rb"`},
		{"a jar in the directory that CLASSPATH's dir/* names", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=CLASSPATH=/opt/j/*\nExecStart=/usr/bin/true\n", "opt/j/a.jar": ""},
			modes: map[string]os.FileMode{"opt/j/a.jar": 0o666},
		}, `"/opt/j/a.jar"`},
		{"a file in a package directory under PYTHONPATH", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=PYTHONPATH=/opt/py\nExecStart=/usr/bin/true\n", "opt/py/pkg/__init__.py": ""},
			modes: map[string]os.FileMode{"opt/py/pkg/__init__.py": 0o666},
		}, `"/opt/py/pkg/__init__.py"`},
		{"the program that unshare -R runs inside its tree, from its -w", tree{
			files: map[string]string{unit: "[Service]\nExecStart=/usr/bin/unshare -R /srv/u -w /w ./run\n", "srv/u/w/run": ""},
			modes: map[string]os.FileMode{"srv/u/w/run": 0o666},
		}, `"/srv/u/w/./run"`},
		{"a script that a unit names as ${APP} from its own Environment=", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=APP=/opt/e/run.py\nExecStart=/usr/bin/python3 ${APP}\n"}, modes: map[string]os.FileMode{"opt/e": 0o777},
		}, `"/opt/e/run.py"`},
		{"a script named as ${APP} that an EnvironmentFile= sets over Environment=", tree{
			files: map[string]string{
				unit:              "[Service]\nEnvironmentFile=/etc/default/app\nEnvironment=APP=/usr/share/app.py\nExecStart=/usr/bin/python3 ${APP}\n",
				"etc/default/app": "APP=/opt/e/run.py\n",
			},
			modes: map[string]os.FileMode{"opt/e": 0o777},
		}, `"/opt/e/run.py"`},
		{"a script that a whole-word $APP names, with a no-break space that systemd does not split at", tree{
			files: map[string]string{unit: "[Service]\nEnvironment=APP=/opt/e\u00a0x/run.py\nExecStart=/usr/bin/python3 $APP\n"},
			modes: map[string]os.FileMode{"opt/e\u00a0x": 0o777},
		}, `x/run.py`},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, _ := host(t, []acct{{"ops", 1, "ops", "1001", ""}}, row.tr)
			got, dangers := reasons(t, e, []string{"ops"}, nil)
			if (row.want == "") != (got["ops"] == "") || !strings.Contains(got["ops"], row.want) || len(dangers) != 0 {
				t.Errorf("reason %q, dangers %q; want a reason with %q", got["ops"], dangers, row.want)
			}
		})
	}
}

func TestScanCountsTheGroupThatSudoRunsAsForWhatTheAccountCanChange(t *testing.T) {
	// ops has the test user's gid, which owns /opt/g, and grp is not in ops: only `sudo -g ops` reaches the directory
	const rule = "User x may run the following commands on host:\n    (svc : ops) /bin/ls\n"
	gid := rootownedtest.OtherGID()
	e, _ := host(t, []acct{{"grp", 1, "grp", strconv.Itoa(gid), rule}, {"svc", 2, "svc", strconv.Itoa(gid + 1), ""}}, tree{
		files: map[string]string{"etc/systemd/system/app.service": "[Service]\nExecStart=/opt/g/run\n"},
		modes: map[string]os.FileMode{"opt/g": 0o770},
	})
	got, _ := reasons(t, e, []string{"grp"}, RoleSudo{"grp": {"svc": {"/bin/ls"}}})
	if !strings.Contains(got["grp"], `"/opt/g/run"`) {
		t.Errorf("reason %q, want one for /opt/g/run", got["grp"])
	}
}

func TestScanCountsAPathThatAUnitOrACronLineRunsAsItsUserOnlyWhenTheUserReachesRoot(t *testing.T) {
	const all = "User x may run the following commands on host:\n    (ALL) ALL\n"
	accounts := []acct{{"ops", 1, "ops", "1001", ""}, {"deploy", 2, "deploy", "1002", all}, {"alice", 3, "alice", "1003", ""}}
	unitOf := func(user string) map[string]string {
		return map[string]string{"etc/systemd/system/app.service": "[Service]\nUser=" + user + "\nExecStart=/opt/ur/run\n"}
	}
	for _, row := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"a unit's user that reaches root by sudo", unitOf("deploy"), `role "app.service" runs commands as "deploy", which reaches root`},
		{"a unit's user that does not reach root", unitOf("alice"), ""},
		{"a system crontab line of a user that reaches root by sudo", map[string]string{"etc/crontab": "* * * * * deploy /opt/ur/run\n"}, `runs commands as "deploy", which reaches root`},
		{"a spool crontab of a user that reaches root by sudo", map[string]string{"var/spool/cron/crontabs/deploy": "* * * * * /opt/ur/run\n"},
			`role "/var/spool/cron/crontabs/deploy" runs commands as "deploy", which reaches root`},
		{"a unit's group, by a name with the gid of a listed group", map[string]string{
			"etc/systemd/system/app.service": "[Service]\nUser=alice\nGroup=containers\nExecStart=/opt/ur/run\n",
		}, `"/opt/ur/run", which root runs`},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, _ := host(t, accounts, tree{files: row.files, modes: map[string]os.FileMode{"opt/ur": 0o777}})
			got, dangers := reasons(t, e, []string{"ops"}, nil)
			if (row.want == "") != (got["ops"] == "") || !strings.Contains(got["ops"], row.want) || len(dangers) != 0 {
				t.Errorf("reason %q, dangers %q; want a reason with %q", got["ops"], dangers, row.want)
			}
		})
	}
}

func TestScanReadsDoasAsDoasMatches(t *testing.T) {
	const all = "User x may run the following commands on host:\n    (ALL) ALL\n"
	accounts := []acct{{"web", 1, "web", "1001", ""}, {"deploy", 2, "deploy", "1002", all}, {"alice", 3, "alice", "1003", ""}}
	for _, row := range []struct{ name, conf, want string }{
		{"a permit with no target", "permit nopass web\n", "doas lets it run as root"},
		{"an identity by uid", "permit " + uidOf(1) + "\n", "doas lets it run as root"},
		{"a group identity by gid", "permit :1001\n", "doas lets it run as root"},
		{"a quoted identity", "permit \"web\"\n", "doas lets it run as root"},
		{"a setenv written without blanks", "permit setenv{A=1} web\n", "doas lets it run as root"},
		{"a target by uid 0", "permit web as 0\n", "doas lets it run as root"},
		{"a target that reaches root by sudo", "permit web as deploy\n", `runs commands as "deploy", which reaches root`},
		{"a target by the uid of an account that reaches root", "permit web as " + uidOf(2) + "\n", `runs commands as "deploy", which reaches root`},
		{"a target by a uid that no account has", "permit web as 4242\n", "doas lets it run as root"},
		{"a target that does not reach root", "permit web as alice\n", ""},
		{"another account's line, a deny and a comment", "permit alice\ndeny web\n# permit web\n", ""},
		{"a line continued after a backslash, with an escaped letter", "permit nopass \\\nw\\eb\n", "doas lets it run as root"},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, _ := host(t, accounts, tree{files: map[string]string{"etc/doas.conf": row.conf}})
			got, _ := reasons(t, e, []string{"web"}, nil)
			if (row.want == "") != (got["web"] == "") || !strings.Contains(got["web"], row.want) {
				t.Errorf("reason %q, want one with %q", got["web"], row.want)
			}
		})
	}
}

func TestScanCountsASourceItCannotReadAsAWayIntoRootWithADangerLine(t *testing.T) {
	big := tree{files: map[string]string{}}
	for i := range maxEntries + 1 {
		big.files["etc/cron.d/"+strconv.Itoa(i)] = ""
	}
	// each directory of the library tree is under maxEntries, and the tree is over it
	const unit = "etc/systemd/system/x.service"
	bigLib := tree{files: map[string]string{unit: "[Service]\nEnvironment=PYTHONPATH=/opt/big\nExecStart=/usr/bin/true\n"}}
	for i := range maxEntries/2 + 1 {
		bigLib.files["opt/big/a/"+strconv.Itoa(i)] = ""
		bigLib.files["opt/big/b/"+strconv.Itoa(i)] = ""
	}
	for _, row := range []struct {
		name     string
		tr       tree
		edit     func(*Env)
		cmd, out string
		stderr   string
		err      error
		want     string
		both     bool
	}{
		{"a family with no list of root groups", tree{}, func(e *Env) { e.Family = rootgroups.Unknown }, "", "", "", nil, "no list of groups", true},
		{"a unit file that is too long", tree{files: map[string]string{"etc/systemd/system/big.service": strings.Repeat("#", maxText+1)}}, nil, "", "", "", nil, "longer than", true},
		{"a directory with too many entries", big, nil, "", "", "", nil, "more than", true},
		{"a pipe in a unit directory", tree{fifos: []string{"etc/systemd/system/x.service"}}, nil, "", "", "", nil, "not a regular file", true},
		{"sudo output that is not sudo's, for every account, in 1 danger line", tree{}, nil, "sudo -n -l", "hello\n", "", nil, "unrecognised output", true},
		{"sudo that warns on stderr", tree{}, nil, "sudo -n -l -U ops", "User x may run the following commands on host:\n", "sudo: syntax error\n", nil, "stderr", true},
		{"sudo that says no rules and exits with 2", tree{}, nil, "sudo -n -l -U ops", "User ops is not allowed to run sudo on host.\n", "", runnertest.Exit{Code: 2}, "exit status 2", true},
		{"sudoers from sss", tree{files: map[string]string{"etc/nsswitch.conf": "sudoers: files sss\n"}}, nil, "", "", "", nil, `"sudoers" cannot be read`, true},
		{"groups from sss, which may hold a group with a listed gid", tree{files: map[string]string{"etc/nsswitch.conf": "group: files sss\n"}}, nil, "", "", "", nil, `"group" cannot be read`, true},
		{"a root group's entry that getent did not print", tree{}, nil, "getent group sudo", "", "", nil, `"group" cannot be read`, true},
		{"a path that root runs and that cannot be examined", tree{
			files: map[string]string{"etc/systemd/system/x.service": "[Service]\nExecStart=/opt/locked/run\n"}, modes: map[string]os.FileMode{"opt/locked": 0o000},
		}, nil, "", "", "", nil, "cannot be examined", true},
		{"a WorkingDirectory= that a specifier leaves unknown", tree{
			files: map[string]string{"etc/systemd/system/x.service": "[Service]\nWorkingDirectory=/srv/%H\nExecStart=/usr/bin/python3 main.py\n"},
		}, nil, "", "", "", nil, `WorkingDirectory=/srv/%H\" names what runs by an expansion that is not known`, true},
		{"a cron line whose command starts with an expansion", tree{files: map[string]string{"etc/crontab": "* * * * * root $APP/run\n"}}, nil, "", "", "", nil, `root $APP/run\" names what runs by an expansion that is not known`, true},
		{"a relative chroot after a cd that may not have run", tree{files: map[string]string{"var/spool/cron/crontabs/root": "@daily cd /a||cd /b;chroot j /x\n"}}, nil, "", "", "", nil, `chroot j /x\" names what runs`, true},
		{"a doas identity that the name service cannot look up", tree{files: map[string]string{"etc/doas.conf": "permit nobody\n"}}, nil, "getent passwd nobody", "", "", runnertest.Exit{Code: 1}, `"/etc/doas.conf" cannot be read`, true},
		{"root's entry, for the home cron runs in", tree{}, nil, "getent passwd root", "", "", runnertest.Exit{Code: 1}, `"passwd" cannot be read`, true},
		{"root's entry that getent printed empty, as glibc does for a failing source", tree{}, nil, "getent passwd root", "", "", nil, `"passwd" cannot be read`, true},
		{"groups of 1 account that id cannot list", tree{}, nil, "id -nG ops", "", "", runnertest.Exit{Code: 1}, `account "ops" counts`, false},
		{"a library tree past maxEntries", bigLib, nil, "", "", "", nil, "tree has more than", true},
		{"a unit's group that the name service cannot look up", tree{files: map[string]string{unit: "[Service]\nUser=web\nGroup=containers\n"}},
			nil, "getent group containers", "", "", runnertest.Exit{Code: 1}, `"group" cannot be read`, true},
		{"a relative unshare -w after its -R", tree{files: map[string]string{"var/spool/cron/crontabs/root": "@daily unshare -R /u -w w /x\n"}},
			nil, "", "", "", nil, `unshare -R /u -w w /x\" names what runs`, true},
		{"a ${NAME} that UnsetEnvironment= removes", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nUnsetEnvironment=A\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"a ${NAME} after an empty Environment= resets it", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nEnvironment=\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"a ${NAME} that an EnvironmentFile= of a specifier may set", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nEnvironmentFile=/etc/%H\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"an EnvironmentFile= glob, whose files are not read", tree{files: map[string]string{unit: "[Service]\nEnvironmentFile=-/etc/app/*.conf\nEnvironment=A=/a\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `EnvironmentFile=-/etc/app/*.conf\" names what runs`, true},
		{"a CLASSPATH dir/* whose dir a specifier leaves unknown", tree{files: map[string]string{unit: "[Service]\nEnvironment=CLASSPATH=%H/*\nExecStart=/usr/bin/true\n"}},
			nil, "", "", "", nil, `CLASSPATH=%H/*\" names what runs`, true},
		{"a ${NAME} that an Environment= name of a specifier may set", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nEnvironment=%H=/b\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"a ${NAME} that an UnsetEnvironment= name of a specifier may remove", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nUnsetEnvironment=%H\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"a ${NAME} that the PAM modules of PAMName= may set", tree{files: map[string]string{unit: "[Service]\nPAMName=login\nEnvironment=A=/a\nExecStart=/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh ${A}\" names what runs`, true},
		{"a ${NAME} of a command with the : prefix, which systemd does not substitute", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=/a\nExecStart=:/bin/sh ${A}\n"}},
			nil, "", "", "", nil, `ExecStart=:/bin/sh ${A}\" names what runs`, true},
		{"a whole-word $NAME whose value has a quote, which systemd unquotes", tree{files: map[string]string{unit: "[Service]\nEnvironment=A=\\\"/a\\\"\nExecStart=/bin/sh $A\n"}},
			nil, "", "", "", nil, `ExecStart=/bin/sh $A\" names what runs`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, fake := host(t, []acct{{"ops", 1, "ops", "1001", ""}, {"web", 2, "web", "1002", ""}}, row.tr)
			if row.edit != nil {
				row.edit(&e)
			}
			inner := fake.Script
			fake.Script = func(c runner.Cmd) ([]byte, error) {
				if row.cmd == "" || !strings.HasPrefix(strings.Join(append([]string{c.Name}, c.Args...), " "), row.cmd) {
					return inner(c)
				}
				if c.Stderr != nil {
					_, _ = c.Stderr.Write([]byte(row.stderr))
				}
				return []byte(row.out), row.err
			}
			got, dangers := reasons(t, e, []string{"ops", "web"}, nil)
			if len(dangers) != 1 || !strings.Contains(dangers[0], row.want) || got["ops"] == "" || (got["web"] != "") != row.both {
				t.Errorf("seeds %q, dangers %q; want 1 danger with %q, for every account %v", got, dangers, row.want, row.both)
			}
		})
	}
}

// A crontab is a file, and fstat says so, whatever error a platform's ReadDir would give for it (FreeBSD's is EINVAL):
// a file listed as a directory that cannot be read would count every account.
func TestListTakesAFileForNoDirectoryByItsFstat(t *testing.T) {
	h := &hostState{fs: fstest.MapFS{"etc/crontab": {Data: []byte("* * * * * root /bin/true\n")}}, gapped: map[string]bool{}}
	if entries, isDir := h.list("/etc/crontab"); isDir || entries != nil || len(h.gaps) != 0 {
		t.Errorf("list = %v, a directory %v, gaps %q; want a file and no gap", entries, isDir, h.gaps)
	}
}

func TestAScanThatCannotListTheHostsAccountsCountsEveryAccountAndReturnsNoError(t *testing.T) {
	for _, row := range []struct {
		name string
		list func(ctx context.Context) ([]byte, error)
	}{
		{"getent fails", func(context.Context) ([]byte, error) { return nil, runnertest.Exit{Code: 1} }},
		{"getent hangs past the deadline", func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, fake := host(t, []acct{{"ops", 1, "ops", "1001", ""}}, tree{})
			inner := fake.Script
			fake.Script = func(c runner.Cmd) ([]byte, error) {
				if c.Name == "getent" && len(c.Args) == 1 {
					return row.list(c.Ctx)
				}
				return inner(c)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			res, err := e.Scan(ctx, []string{"ops", "ghost"}, RoleSudo{"ops": {"web": {"/bin/ls"}}})
			var got []string
			for _, s := range res.Seeds {
				got = append(got, s.Account)
			}
			if err != nil || !slices.Equal(got, []string{"ghost", "ops", "web"}) || len(res.Dangers) != 1 || !res.Cut {
				t.Errorf("Scan = seeds %v, dangers %q, cut %v, error %v; want ghost, ops and web as seeds, 1 danger, a cut scan and no error", got, res.Dangers, res.Cut, err)
			}
		})
	}
}
