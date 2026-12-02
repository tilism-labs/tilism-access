package runner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every listed name must have permitted and refused rows, so a new tool or a new form is a change here too. Paths are
// fixtures, except the safe and loose directories, which are real since rootowned reads the disk.
func TestArgvShapesPermitTheirCallersAndRefuseTheRest(t *testing.T) {
	const (
		conn    = "user=root,host=localhost,addr=127.0.0.1"
		timer   = "--quiet --collect --on-active=61s -p AccuracySec=1s --unit=tlmaccess-revert-r1-1700000000"
		bare    = "--pipe --wait --quiet --collect --unit=tlmaccess-apply-oneshot-42.service"
		shot    = bare + " -p IPAddressDeny=any -p RestrictAddressFamilies=AF_UNIX"
		self    = " -- /usr/bin/tlmaccess-apply status"
		ptyShot = "--pty --wait --quiet --collect --unit=tlmaccess-apply-oneshot-42.service -p IPAddressDeny=any -p RestrictAddressFamilies=AF_UNIX"
	)
	safe, loose := dir(t), dir(t)
	if err := os.Chmod(loose, 0o777); err != nil { //nolint:gosec // G302: the fixture is the directory rootowned must refuse
		t.Fatal(err)
	}
	rows := []struct {
		name string
		args string
		ok   bool
	}{
		{"sshd", "-t", true},
		{"sshd", "-t -f " + safe + "/.check-1", true},
		{"sshd", "-T -f /usr/local/etc/ssh/sshd_config -C " + conn, true},
		{"sshd", "-i -e -f /dev/null -o HostKey=/s/hostkey -o PidFile=none -o AllowUsers=probe -o RevokedKeys=/s/krl", true},
		{"sshd", "-t -f " + loose + "/.check-1", false},
		{"sshd", "-t -f /tmp/own_config", false},
		{"sshd", "-t -f " + safe + "/shadow", false},
		{"sshd", "-T -f " + safe + "/.check-1 -C " + conn, true},
		{"sshd", "-T -f " + safe + "/own_config -C " + conn, false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=localhost,addr=127.0.0.1,laddr=192.0.2.1", false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=2001:db8::1,addr=2001:db8::1,laddr=192.0.2.10,lport=22", true},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=web1,addr=192.0.2.1,laddr=192.0.2.10,lport=22", false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=2001:DB8::1,addr=2001:DB8::1,laddr=192.0.2.10,lport=22", false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=192.0.2.1,addr=192.0.2.1,laddr=192.0.2.10,lport=0", false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=192.0.2.1,addr=192.0.2.1,laddr=192.0.2.10,lport=022", false},
		{"sshd", "-T -f /etc/ssh/sshd_config -C user=root,host=192.0.2.1,addr=192.0.2.1,laddr=192.0.2.10,lport=65536", false},
		{"sshd", "-i -e -f /dev/null -o AuthorizedKeysCommand=/s/run", false},
		{"sshd", "-i -e -f /dev/null -o HostKey=/s/../hostkey", false},
		{"sshd", "-i -e -f /dev/null -o PidFile=/etc/passwd", false},
		{"sshd", "-i -e -f /etc/ssh/sshd_config", false},
		{"sshd-session", "", false},
		{"sshd-session", "-i", false},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl " + safe + "/.probe.pub", true},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl" + strings.Repeat(" "+safe+"/.probe.pub", MaxKRLQuery), true},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl" + strings.Repeat(" "+safe+"/.probe.pub", MaxKRLQuery+1), false},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl", false},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl " + safe + "/.probe.pub -l", false},
		{"ssh-keygen", "-Q -f " + loose + "/revoked.krl " + safe + "/.probe.pub", false},
		{"ssh-keygen", "-Q -f " + safe + "/revoked.krl " + safe + "/.probe.pub " + loose + "/.probe.pub", false},
		{"ssh-keygen", "-Q -l -f " + safe + "/revoked.krl", true},
		{"ssh-keygen", "-Q -l -f " + loose + "/revoked.krl", false},
		{"ssh-keygen", "-Q -l -f " + safe + "/revoked.krl /d/.probe.pub", false},
		{"ssh-keygen", "-y -f /etc/ssh/ssh_host_ed25519_key", true},
		{"ssh-keygen", "-k -f " + safe + "/revoked.krl -z 7 /d/.krl-spec", true},
		{"ssh-keygen", "-k -u -f " + safe + "/revoked.krl -s /d/.ca.pub -z 7 /d/.krl-spec", false},
		{"ssh-keygen", "-D /lib/x.so", false},
		{"ssh-keygen", "-w /lib/x.so -y -f /k", false},
		{"ssh-keygen", "-y -f /d/../k", false},
		{"ssh-keygen", "-y -f -k", false},
		{"ssh-keygen", "-k -f " + loose + "/revoked.krl -z 7 /d/.krl-spec", false},
		{"sudo", "-n -l -U alice", true},
		{"sudo", "-n -l -U -i", false},
		{"sudo", "-n -l -U alice id", false},
		{"sudo", "-n sh -c x", false},
		{"systemd-run", timer + " systemctl start tlmaccess-apply.service", true},
		{"systemd-run", shot + " -p WorkingDirectory=/root --setenv=SUDO_USER=alice" + self, true},
		{"systemd-run", strings.Replace(shot, "--collect", "--collect --pty", 1) + " -- /usr/bin/tlmaccess-apply init", true},
		{"systemd-run", timer + " systemctl start evil.service", false},
		{"systemd-run", timer + " /bin/sh -c x", false},
		{"systemd-run", shot + " -p ExecStartPre=/bin/sh" + self, false},
		{"systemd-run", shot + " --setenv=LD_PRELOAD=/x" + self, false},
		{"systemd-run", shot + " --setenv=SUDO_USER=" + self, false},
		{"systemd-run", shot + " --setenv=SUDO_USER=a\x01b" + self, false},
		{"systemd-run", shot + " -- /tmp/tlmaccess-apply status", false},
		{"systemd-run", bare + " -p RestrictAddressFamilies=AF_UNIX" + self, false},
		{"systemd-run", bare + " -p IPAddressDeny=any" + self, false},
		{"systemd-run", shot + " -p RestrictAddressFamilies=AF_INET" + self, false},
		{"systemd-run", shot + " -p MemoryMax=" + self, false},
		{"systemd-run", shot + " -p ReadWritePaths=/a\x01b" + self, false},
		{"systemd-run", shot + " -p WorkingDirectory=/a/../b" + self, false},
		// The runtime directory is sshd's and nothing else, since systemd makes whatever directory the value names.
		{"systemd-run", shot + " -p RuntimeDirectory=sshd" + self, true},
		{"systemd-run", shot + " -p RuntimeDirectory=../etc" + self, false},
		{"systemd-run", shot + " -p RuntimeMaxSec=2400" + self, true},
		{"systemd-run", shot + " -p RuntimeMaxSec=infinity" + self, false},
		{"systemd-run", ptyShot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join", true},
		{"systemd-run", shot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join --code-stdout", true},
		// Off a terminal, a join's code reaches root only through the parent's code file, so --pipe needs --code-stdout.
		{"systemd-run", shot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join", false},
		{"systemd-run", shot + " -p RuntimeMaxSec=4800" + self, false},
		{"systemd-run", ptyShot + self, false},
		{"systemd-run", ptyShot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join --self-addr 192.0.2.10 --self-addr 2001:db8::1", true},
		{"systemd-run", shot + " -- /usr/bin/tlmaccess-apply status --self-addr 192.0.2.10", false},
		{"systemd-run", ptyShot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join --self-addr=192.0.2.10", false},
		{"systemd-run", ptyShot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join --self-addr 2001:DB8::1", false},
		{"systemd-run", ptyShot + " -p RuntimeMaxSec=4800 -- /usr/bin/tlmaccess-apply join" + strings.Repeat(" --self-addr 192.0.2.10", 17), false},
		{"getent", "passwd alice", true},
		{"getent", "passwd" + strings.Repeat(" alice", MaxGetentKeys), true},
		{"getent", "group" + strings.Repeat(" 1000", MaxGetentKeys+1), false},
		{"getent", "group", true},
		{"getent", "hosts example.invalid", false},
		{"getent", "passwd -s", false},
		{"id", "-nG alice", true},
		{"id", "-G -u", false},
		{"visudo", "-cf " + safe + "/tilism", true},
		{"visudo", "-V", true},
		{"visudo", "-c -x", false},
		{"visudo", "-cf " + loose + "/tilism", false},
		{"tlmaccess-apply", "watchdog -id r1", true},
		{"tlmaccess-apply", "status", false},
		{"useradd", "-m -s /bin/bash -p * alice", true},
		{"useradd", "-r -M -U -d /nonexistent -s /usr/sbin/nologin -p * svc", true},
		{"useradd", "-r -M -N -d /nonexistent -s /usr/sbin/nologin -p * svc", false},
		{"useradd", "-r -M -U -d /nonexistent -s /bin/bash -p * svc", false},
		{"useradd", "-r -M -U -s /usr/sbin/nologin -p * svc", false},
		{"useradd", "-m -s /bin/bash -p * -o", false},
		{"useradd", "-m -s /tmp/sh -p * alice", false},
		{"usermod", "-aG wheel alice", true},
		{"chpasswd", "-e", true},
		{"chpasswd", "-e -c SHA512", false},
		{"usermod", "-aG wheel --root", false},
		{"groupadd", "--system tilism", true},
		{"groupadd", "--system -f", false},
		{"gpasswd", "-d alice wheel", true},
		{"gpasswd", "-d alice -A", false},
		{"adduser", "-D -s /bin/sh alice", true},
		{"adduser", "-S -D -H -h /nonexistent -s /sbin/nologin -G svc svc", true},
		{"adduser", "-S -D -H -h /nonexistent -s /sbin/nologin svc", false},
		{"adduser", "-S -D -H -h /nonexistent -s /bin/sh -G svc svc", false},
		{"adduser", "-S -D -H -s /sbin/nologin -G svc svc", false},
		{"adduser", "-D -s /bin/sh -h", false},
		{"addgroup", "alice wheel", true},
		{"addgroup", "-S tilism", true},
		{"addgroup", "-g 0 x", false},
		{"delgroup", "alice wheel", true},
		{"delgroup", "-x alice", false},
		{"getfacl", "-hnq " + loose + "/run", true},
		{"getfacl", "-R /", false},
		{"getfacl", "-hnq -", false},
		{"systemctl", "daemon-reload", true},
		{"systemctl", "start --no-block tlmaccess-apply.service", true},
		{"systemctl", "start tlmaccess-revert-r1-1700000000.timer", true},
		{"systemctl", "enable --now tlmaccess-apply.timer", true},
		{"systemctl", "show -p ActiveState --value tlmaccess-apply.path", true},
		{"systemctl", "reset-failed tlmaccess-apply.path", true},
		{"systemctl", "reload sshd.service", true},
		{"systemctl", "is-active --quiet ssh.service", true},
		{"systemctl", "is-active --quiet sshd.socket", true},
		{"systemctl", "kill --signal=SIGKILL session-5.scope", true},
		{"systemctl", "kill --signal=SIGKILL session-c3.scope", true},
		{"systemctl", "kill --signal=SIGKILL ssh.service", false},
		{"systemctl", "poweroff", false},
		{"systemctl", "start debug-shell.service", false},
		{"systemctl", "disable --now ssh.service", false},
		{"systemctl", "start tlmaccess-revert-.timer", false},
		{"systemctl", "start /tmp/x.service", false},
		{"systemctl", "start -H host tlmaccess-apply.service", false},
		{"rc-service", "sshd status", true},
		{"rc-service", "cron status", false},
		{"service", "sshd reload", true},
		{"service", "openssh reload", true},
		{"service", "cron reload", false},
		{"journalctl", "-o short-unix --no-pager -q _SYSTEMD_UNIT=ssh.service _UID=0 --since @100", true},
		{"journalctl", "-F _SYSTEMD_UNIT --no-pager -q", true},
		{"journalctl", "--no-pager -q -o json --output-fields=_PID,MESSAGE --since=@100 _UID=0 _PID=7", true},
		{"journalctl", "-o short-unix --no-pager -q --show-cursor -n 500 _UID=0 _EXE=/usr/sbin/sshd _TRANSPORT=syslog --after-cursor=s=5d67;i=1b0", true},
		{"journalctl", "-o short-unix --no-pager -q --show-cursor -n 0", true},
		{"journalctl", "--no-pager --show-cursor=x", false},
		{"journalctl", "-q _UID=0", false},
		{"journalctl", "-D /x", false},
		{"journalctl", "--file=/x", false},
		{"journalctl", "/var/log/x.journal", false},
		{"pw", "useradd -n alice -m -s /bin/sh -h -", true},
		{"pw", "useradd -n svc -d /nonexistent -s /usr/sbin/nologin -g svc -h -", true},
		{"pw", "useradd -n svc -d /nonexistent -s /usr/sbin/nologin -h -", false},
		{"pw", "useradd -n svc -d /nonexistent -s /bin/sh -g svc -h -", false},
		{"pw", "groupmod wheel -m alice", true},
		{"pw", "groupadd -n tilism", true},
		{"pw", "useradd -n alice -u 0 -o", false},
		{"ps", "-axww -o pid=,ppid=,uid=,command=", true},
		{"ps", "-axww -o pid= -E", false},
		{"configctl", "openssh restart", true},
		{"configctl", "system halt", false},
		{"sockstat", "-46l -P tcp", true},
		{"sockstat", "-46l", false},
	}
	path := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	have := map[string][2]bool{}
	for _, c := range rows {
		err := CheckArgv(c.name, strings.Fields(c.args), path)
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, ErrBadArgv)) {
			t.Errorf("%s %s: err = %v, want permitted %v", c.name, c.args, err, c.ok)
		}
		h := have[c.name]
		if c.ok {
			h[0] = true
		} else {
			h[1] = true
		}
		have[c.name] = h
	}
	for _, set := range [][]program{allPrograms, linuxPrograms, freebsdPrograms, opnsensePrograms} {
		for _, p := range set {
			h := have[p.name]
			switch {
			case p.neverRun && h[0]:
				t.Errorf("%s is never run, and has a permitted row (has %v)", p.name, h)
			case !p.neverRun && !h[0], !h[1]:
				t.Errorf("%s needs a permitted row and a refused row (has %v)", p.name, h)
			}
		}
	}
}

// Host judges the shape of every command before it builds the process, whatever the platform and whether or not the
// tool is installed: a refusal is the program's rule and not the host's state.
func TestCommandRefusesAnArgvOutsideTheProgramsShape(t *testing.T) {
	d := dir(t)
	put(t, filepath.Join(d, "sudo"), "", 0o755)
	h := newHost(tools{programs: linuxTools().programs, dirs: []string{d}})
	for _, c := range []struct {
		name string
		args []string
		want error
	}{
		{"sudo", []string{"-n", "-l", "-U", "alice"}, nil},
		{"sudo", []string{"-n", "sh", "-c", "id"}, ErrBadArgv},
		{"visudo", []string{"-x"}, ErrBadArgv},
	} {
		if _, err := h.command(Cmd{Name: c.name, Args: c.args}); !errors.Is(err, c.want) {
			t.Errorf("command(%s %q) = %v, want %v", c.name, c.args, err, c.want)
		}
	}
}
