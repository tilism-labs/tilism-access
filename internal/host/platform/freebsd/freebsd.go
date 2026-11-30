// Package freebsd is the FreeBSD platform for a plain FreeBSD server (pw, the base sshd), and it gives argv only. On an
// appliance (OPNsense, pfSense, TrueNAS) a marker file makes this variant not match, so the host fails closed.
package freebsd

import (
	_ "embed"
	"errors"
	"io/fs"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/names"
)

//go:embed profiles/base.json
var baseProfile []byte

func OS() platform.OS {
	return platform.OS{
		Detect: Detect,
		Variants: []platform.Variant{{
			Match:   func(f platform.Facts) bool { return f.OS == "freebsd" && f.Marker == "" },
			Profile: baseProfile,
			New:     func(p platform.Profile, host, _ fs.FS) platform.Platform { return &FreeBSD{profile: p, host: host} },
		}},
	}
}

// Detect names the first appliance marker that exists. A marker that cannot be examined is an error, never "not an
// appliance".
func Detect(host fs.FS) (platform.Facts, error) {
	marker, err := platform.FindMarker(host)
	if err != nil {
		return platform.Facts{}, err
	}
	return platform.Facts{OS: "freebsd", Marker: marker}, nil
}

type FreeBSD struct {
	profile platform.Profile
	host    fs.FS
}

func (*FreeBSD) Version() int                { return platform.Version }
func (f *FreeBSD) Profile() platform.Profile { return f.profile }
func (*FreeBSD) Init() platform.Init         { return platform.InitService }
func (*FreeBSD) RunDir() string              { return "/var/run/tlmaccess" }

func (f *FreeBSD) NologinShell() (string, bool) {
	const shell = "/usr/sbin/nologin"
	if ok, err := platform.Exists(f.host, shell); err != nil || !ok {
		return "", false
	}
	return shell, true
}

// PasswordFile is master.passwd, because FreeBSD's getent has no shadow database.
func (*FreeBSD) PasswordFile() string { return "/etc/master.passwd" }

// ShebangMax is MAXSHELLCMDLEN, a page: imgact_shell reads the #! line from the first page of the image.
func (*FreeBSD) ShebangMax() int { return 4096 }

func (*FreeBSD) Sudoers() string { return "/usr/local/etc/sudoers" }

func (*FreeBSD) SecurePath() []string {
	return []string{"/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"}
}

// RootSources has no unit files: FreeBSD's services are rc.d scripts, which are shell, so they are judged as files and
// what they run is not followed.
func (*FreeBSD) RootSources() platform.RootSources {
	scripts := []string{"/etc/rc.d", "/usr/local/etc/rc.d"}
	for _, base := range []string{"/etc/periodic", "/usr/local/etc/periodic"} {
		for _, kind := range []string{"daily", "weekly", "monthly", "security"} {
			scripts = append(scripts, base+"/"+kind)
		}
	}
	return platform.RootSources{
		Crontabs:     []string{"/etc/crontab", "/etc/cron.d", "/usr/local/etc/cron.d"},
		RootCrontabs: []string{"/var/cron/tabs/root"},
		ScriptDirs:   scripts,
		CommandPath:  []string{"/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"},
		Sockets:      []string{"/var/run/docker.sock", "/var/run/podman/podman.sock", "/var/run/containerd/containerd.sock"},
		Doas:         []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"},
	}
}

// RegularUIDs is 1000 to 32000, which adduser(8) gives a regular account. The uids below are the base system's and the
// ports' service accounts.
func (*FreeBSD) RegularUIDs() (first, last int, err error) { return 1000, 32000, nil }

// CreateAccount sets the password field to "*" with `-h -`: pw's `-p` is the password expiry, so Linux's `-p '*'` does
// not translate.
func (*FreeBSD) CreateAccount(name string) platform.Argv {
	return platform.Argv{Name: "pw", Args: []string{"useradd", "-n", name, "-m", "-s", "/bin/sh", "-h", "-"}}
}

// CreateProbeAccount names the primary group with -g: without it pw useradd takes the `defaultgroup` of pw.conf, or an
// existing group of the account's name, and either is a group that tilism did not make.
func (*FreeBSD) CreateProbeAccount(name, shell string) platform.Argv {
	return platform.Argv{Name: "pw", Args: []string{"useradd", "-n", name, "-d", names.ProbeHome, "-s", shell, "-g", name, "-h", "-"}}
}

// CreateProbeGroup makes the group that CreateProbeAccount names, and pw groupadd fails where the group exists, so the
// account's primary group is always one that tilism made. A pw.conf that sets `extragroups` adds other groups, which
// adoption refuses, so that host fails closed.
func (*FreeBSD) CreateProbeGroup(name string) (platform.Argv, bool) {
	return platform.Argv{Name: "pw", Args: []string{"groupadd", "-n", name}}, true
}

// SetProbePassword is none: `-h -` already gives the account "*".
func (*FreeBSD) SetProbePassword(string) (platform.Argv, bool) { return platform.Argv{}, false }

// AddToGroup appends one account, where `pw usermod -G` would replace the whole list.
func (*FreeBSD) AddToGroup(account, group string) platform.Argv {
	return platform.Argv{Name: "pw", Args: []string{"groupmod", group, "-m", account}}
}

func (*FreeBSD) RemoveFromGroup(account, group string) platform.Argv {
	return platform.Argv{Name: "pw", Args: []string{"groupmod", group, "-d", account}}
}

func (*FreeBSD) CreateSystemGroup(group string) platform.Argv {
	return platform.Argv{Name: "pw", Args: []string{"groupadd", "-n", group}}
}

// LoginLog is the auth log that syslogd writes, which any local process can write to.
func (*FreeBSD) LoginLog() platform.LoginLog { return platform.LoginLog{File: "/var/log/auth.log"} }

// ReloadSshd is /etc/rc.d/sshd, which runs sshd_configtest first and then signals the running daemon.
func (*FreeBSD) ReloadSshd() (platform.Reload, error) {
	return platform.Reload{Argv: platform.Argv{Name: "service", Args: []string{"sshd", "reload"}}}, nil
}

// RevertTimer is none: FreeBSD has no transient timer unit, so the revert is core's watchdog, and cron's every-minute
// run is the backstop.
func (*FreeBSD) RevertTimer(string, time.Duration) (platform.Argv, bool) {
	return platform.Argv{}, false
}

// errNoBoot is FreeBSD's Boot: kern.boottime moves when the wall clock is set, so it cannot tell a reboot from a clock
// set. Every window is then due at its first run, which reverts a widening and never holds a narrowing back.
var errNoBoot = errors.New("FreeBSD gives no boot identity that a setting of the clock leaves alone")

func (*FreeBSD) Boot() (platform.Boot, error) { return platform.Boot{}, errNoBoot }
