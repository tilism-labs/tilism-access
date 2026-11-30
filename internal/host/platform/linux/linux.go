// Package linux is the Linux platform, variant auto: it picks among what a host has (useradd or adduser, systemd or
// OpenRC or the service script) and gives argv only. It runs nothing and reads only through the fs.FS it is built with,
// so it has no build tag.
package linux

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/names"
)

//go:embed profiles/auto.json
var autoProfile []byte

const (
	sysvSSH         = "/etc/init.d/ssh"
	systemdRunDir   = "/run/systemd/system"
	osRelease       = "/etc/os-release"
	loginDefs       = "/etc/login.defs"
	defaultFirstUID = 1000
	defaultLastUID  = 60000
)

var (
	// nologinShells are in the order that [Linux.NologinShell] prefers them. /usr/bin/false is the only one on a host
	// that has dropped the /bin link.
	nologinShells = []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}
	unitDirs      = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	sshdUnits     = []string{"ssh", "sshd"}
	// distroIDs are the os-release IDs that variant auto is written for and tested on. A Linux host with any other
	// ID (or none) is refused, because its account tools and unit names are not known.
	distroIDs = []string{"ubuntu", "debian"}
)

// OS is the Linux definition for platform.Select. have says whether a tool is installed, so that the platform runs
// nothing to find out.
func OS(have func(tool string) bool) platform.OS {
	return platform.OS{
		Detect: Detect,
		Variants: []platform.Variant{{
			Match: func(f platform.Facts) bool {
				return f.OS == "linux" && f.Marker == "" && slices.Contains(distroIDs, f.ID)
			},
			Profile: autoProfile,
			New: func(p platform.Profile, host, raw fs.FS) platform.Platform {
				return &Linux{profile: p, host: host, raw: raw, have: have}
			},
		}},
	}
}

// Detect reads the os-release ID and the appliance marker. A host with no os-release has no ID, and one that cannot
// be read is an error, never "no ID".
func Detect(host fs.FS) (platform.Facts, error) {
	id, err := osReleaseID(host)
	if err != nil {
		return platform.Facts{}, err
	}
	marker, err := platform.FindMarker(host)
	if err != nil {
		return platform.Facts{}, err
	}
	return platform.Facts{OS: "linux", ID: id, Marker: marker}, nil
}

func osReleaseID(host fs.FS) (string, error) {
	f, err := host.Open(strings.TrimPrefix(osRelease, "/"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(text), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ID="); ok {
			return strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)), nil
		}
	}
	return "", nil
}

type Linux struct {
	profile platform.Profile
	host    fs.FS
	raw     fs.FS
	have    func(tool string) bool
}

func (*Linux) Version() int                { return platform.Version }
func (l *Linux) Profile() platform.Profile { return l.profile }
func (*Linux) RunDir() string              { return "/run/tlmaccess" }

// Init is the init system of the host, and InitNone where a file that decides it cannot be examined.
func (l *Linux) Init() platform.Init {
	system, _ := l.initSystem()
	return system
}

// SystemdRuns is whether systemd is PID 1 on host: systemctl is there and systemd's runtime directory is. A directory
// that cannot be examined is an error and not a "no".
func SystemdRuns(host fs.FS, have func(tool string) bool) (bool, error) {
	if !have("systemctl") {
		return false, nil
	}
	return platform.Exists(host, systemdRunDir)
}

func (l *Linux) initSystem() (platform.Init, error) {
	ok, err := SystemdRuns(l.host, l.have)
	if err != nil {
		return platform.InitNone, err
	}
	if ok {
		return platform.InitSystemd, nil
	}
	if l.have("rc-service") {
		return platform.InitOpenRC, nil
	}
	if l.have("service") {
		ok, err := platform.Exists(l.host, sysvSSH)
		if err != nil {
			return platform.InitNone, err
		}
		if ok {
			return platform.InitService, nil
		}
	}
	return platform.InitNone, nil
}

func IsNologinShell(shell string) bool { return slices.Contains(nologinShells, shell) }

func (l *Linux) NologinShell() (string, bool) {
	for _, s := range nologinShells {
		ok, err := platform.Exists(l.host, s)
		if err != nil {
			return "", false
		}
		if ok {
			return s, true
		}
	}
	return "", false
}

func (*Linux) PasswordFile() string { return "/etc/shadow" }

// ShebangMax is the BINPRM_BUF_SIZE of Linux before 5.1, 128 bytes. A check that read 256 on an older kernel would
// judge words of a #! line that the kernel cuts off, so the smaller size holds on both and a longer line is refused.
func (*Linux) ShebangMax() int { return 128 }

// Sudoers is /etc/sudoers, which sudo reads, and sudo-rs too unless /etc/sudoers-rs is there.
func (*Linux) Sudoers() string { return "/etc/sudoers" }

// SecurePath is the package directories. /usr/local is left out, because Debian has let its group staff write there.
func (*Linux) SecurePath() []string { return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} }

// RootSources are the places of systemd's units, cron, anacron, the init.d scripts and the container and VM runtimes on a
// Debian-family host, and of doas.conf.
func (*Linux) RootSources() platform.RootSources {
	// systemd reads units and their drop-ins from these directories, including the generators' output under /run that PID
	// 1 loads as root. The order is precedence, highest first, which a same-named drop-in follows. The placement of /lib,
	// after /usr/lib, is not confirmed against systemd.
	systemd := []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
		"/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system",
		"/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
		"/lib/systemd/system", "/run/systemd/generator.late"}
	return platform.RootSources{
		UnitDirs:     systemd,
		DropInDirs:   slices.Clone(systemd),
		Crontabs:     []string{"/etc/crontab", "/etc/cron.d"},
		RootCrontabs: []string{"/var/spool/cron/crontabs/root", "/var/spool/cron/root"},
		Anacrontabs:  []string{"/etc/anacrontab"},
		ScriptDirs:   []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/init.d"},
		CommandPath:  []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"},
		Sockets: []string{"/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock", "/run/crio/crio.sock",
			"/var/snap/lxd/common/lxd/unix.socket", "/var/lib/lxd/unix.socket", "/run/libvirt/libvirt-sock",
			"/run/k3s/containerd/containerd.sock", "/run/buildkit/buildkitd.sock"},
		Doas: []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"},
	}
}

// RegularUIDs is [ParseRegularUIDs] of the host's login.defs, and 1000 and 60000 where the file is absent.
func (l *Linux) RegularUIDs() (first, last int, err error) {
	text, err := fs.ReadFile(l.host, strings.TrimPrefix(loginDefs, "/"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	if first, last, err = ParseRegularUIDs(text); err != nil {
		return 0, 0, fmt.Errorf("%s: %w", loginDefs, err)
	}
	return first, last, nil
}

// ParseRegularUIDs is the UID_MIN and UID_MAX of a login.defs, and 1000 and 60000 for a setting that the text lacks. A
// value that is not a positive number, or a range that is empty, is an error: guessing could let a service account through.
func ParseRegularUIDs(text []byte) (first, last int, err error) {
	first, last = defaultFirstUID, defaultLastUID
	for _, line := range strings.Split(string(text), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || (f[0] != "UID_MIN" && f[0] != "UID_MAX") {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n < 1 {
			return 0, 0, fmt.Errorf("%s %q is not a positive number", f[0], f[1])
		}
		if f[0] == "UID_MIN" {
			first = n
		} else {
			last = n
		}
	}
	if last < first {
		return 0, 0, fmt.Errorf("UID_MAX %d is below UID_MIN %d", last, first)
	}
	return first, last, nil
}

func (l *Linux) CreateAccount(name string) platform.Argv {
	if l.have("useradd") {
		return platform.Argv{Name: "useradd", Args: []string{"-m", "-s", "/bin/bash", "-p", "*", name}}
	}
	return platform.Argv{Name: "adduser", Args: []string{"-D", "-s", "/bin/sh", name}}
}

// CreateProbeAccount gives the account a home that does not exist, so that nothing in a home directory can run or
// authorize a login as it. -U makes its own primary group and fails where that group exists, since tilism does not join a
// group that it did not make.
func (l *Linux) CreateProbeAccount(name, shell string) platform.Argv {
	if l.have("useradd") {
		return platform.Argv{Name: "useradd", Args: []string{"-r", "-M", "-U", "-d", names.ProbeHome, "-s", shell, "-p", "*", name}}
	}
	return platform.Argv{Name: "adduser", Args: []string{"-S", "-D", "-H", "-h", names.ProbeHome, "-s", shell, "-G", name, name}}
}

// CreateProbeGroup is needed only where adduser makes the account, which takes a group that exists.
func (l *Linux) CreateProbeGroup(name string) (platform.Argv, bool) {
	if l.have("useradd") {
		return platform.Argv{}, false
	}
	return platform.Argv{Name: "addgroup", Args: []string{"-S", name}}, true
}

// SetProbePassword is needed only where adduser made the account, which BusyBox leaves with a "!" password. chpasswd -e
// stores the string it is given as it is, so "*" reaches the password file unchanged.
func (l *Linux) SetProbePassword(name string) (platform.Argv, bool) {
	if l.have("useradd") {
		return platform.Argv{}, false
	}
	return platform.Argv{Name: "chpasswd", Args: []string{"-e"}, Stdin: name + ":*\n"}, true
}

func (l *Linux) AddToGroup(account, group string) platform.Argv {
	if l.have("usermod") {
		return platform.Argv{Name: "usermod", Args: []string{"-aG", group, account}}
	}
	return platform.Argv{Name: "addgroup", Args: []string{account, group}}
}

func (l *Linux) RemoveFromGroup(account, group string) platform.Argv {
	if l.have("gpasswd") {
		return platform.Argv{Name: "gpasswd", Args: []string{"-d", account, group}}
	}
	return platform.Argv{Name: "delgroup", Args: []string{account, group}}
}

func (l *Linux) CreateSystemGroup(group string) platform.Argv {
	if l.have("groupadd") {
		return platform.Argv{Name: "groupadd", Args: []string{"--system", group}}
	}
	return platform.Argv{Name: "addgroup", Args: []string{"-S", group}}
}

// SshdExes are the places where Linux distributions put the files that sshd's processes run, including the helper
// directories of sshd-session. It is the 1 list of them: the journal match of LoginLog and the program that the runner
// signals both take it from here.
func SshdExes() []string {
	return []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
		"/usr/lib/ssh/sshd-session", "/usr/libexec/sshd-session"}
}

// LoginLog is the journal under systemd, and otherwise the auth log that syslog writes. The journal's executables are
// those of [SshdExes].
func (l *Linux) LoginLog() platform.LoginLog {
	if l.Init() == platform.InitSystemd {
		return platform.LoginLog{JournalExes: SshdExes()}
	}
	return platform.LoginLog{File: "/var/log/auth.log"}
}

// ReloadSshd reloads through the init system. Under systemd it also asks whether the service is up and whether its
// socket is, because sshd may be started by the socket on the first connection, with nothing yet to reload.
func (l *Linux) ReloadSshd() (platform.Reload, error) {
	system, err := l.initSystem()
	if err != nil {
		return platform.Reload{}, err
	}
	switch system {
	case platform.InitSystemd:
		unit, err := l.sshdUnit()
		if err != nil {
			return platform.Reload{}, err
		}
		return platform.Reload{
			Argv:    platform.Argv{Name: "systemctl", Args: []string{"reload", unit + ".service"}},
			Running: platform.Argv{Name: "systemctl", Args: []string{"is-active", "--quiet", unit + ".service"}},
			Standby: platform.Argv{Name: "systemctl", Args: []string{"is-active", "--quiet", unit + ".socket"}},
		}, nil
	case platform.InitOpenRC:
		return platform.Reload{Argv: platform.Argv{Name: "rc-service", Args: []string{"sshd", "reload"}}}, nil
	case platform.InitService:
		return platform.Reload{Argv: platform.Argv{Name: "service", Args: []string{"ssh", "reload"}}}, nil
	case platform.InitNone:
	}
	return platform.Reload{}, errors.New("no way to reload sshd found (systemd, OpenRC, service)")
}

// RevertTimer is a transient systemd timer whose service only starts apply's unit. It is armed 1 second past within, so
// that the run it starts finds the deadline passed.
func (l *Linux) RevertTimer(id string, within time.Duration) (platform.Argv, bool) {
	if l.Init() != platform.InitSystemd || !l.have("systemd-run") {
		return platform.Argv{}, false
	}
	return platform.Argv{Name: "systemd-run", Args: []string{
		"--quiet", "--collect", "--on-active=" + strconv.FormatInt(int64(within/time.Second)+1, 10) + "s", "-p", "AccuracySec=1s",
		"--unit=tlmaccess-revert-" + id, "systemctl", "start", "tlmaccess-apply.service"}}, true
}

// sshdUnit is the name ("ssh" or "sshd") of the sshd service that a unit directory holds, and an error when none
// does or a directory cannot be examined.
func (l *Linux) sshdUnit() (string, error) {
	for _, name := range sshdUnits {
		for _, dir := range unitDirs {
			ok, err := platform.Exists(l.host, dir+"/"+name+".service")
			if err != nil {
				return "", err
			}
			if ok {
				return name, nil
			}
		}
	}
	return "", errors.New("no ssh.service or sshd.service unit found")
}
