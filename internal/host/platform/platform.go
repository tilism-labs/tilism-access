// Package platform is what host code asks of an operating system, as one versioned interface. A platform answers
// questions about the host and turns an action that core decided on into argv, but it never decides whether access
// changes and never runs anything.
package platform

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"strings"
	"time"
)

// Version is the interface version this core speaks. Select refuses a platform that reports any other.
const Version = 6

type Boot struct {
	// ID names the boot, and a host that boots again has another. "" is the reading of a host that gave none, and no
	// boot that a window was armed in matches it.
	ID string
	// Since is the time since the boot, which keeps counting through a suspend and which no setting of the wall clock
	// moves.
	Since time.Duration
}

var bootIDGrammar = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidBootID(id string) bool { return bootIDGrammar.MatchString(id) }

type Init string

const (
	InitSystemd Init = "systemd"
	InitOpenRC  Init = "openrc"
	InitService Init = "service"
	InitNone    Init = "none"
)

// Argv is one command a platform asks core to run: Name is a program name on runner's list, never a path, and
// runner.Host refuses a name or an argument list its pins do not permit. Stdin is what the program reads on its
// standard input, empty for none.
type Argv struct {
	Name  string
	Args  []string
	Stdin string
}

// Platform is one variant of an OS, built from its validated profile. The host files it reads come from the host
// it was built with, never from a global.
type Platform interface {
	Version() int
	Profile() Profile
	Init() Init
	// RunDir is the root-only directory for short-lived files when the state tree cannot be trusted.
	RunDir() string
	NologinShell() (shell string, ok bool)
	// PasswordFile is the file whose lines start with an account's name and its password field: /etc/shadow, or
	// /etc/master.passwd where getent has no shadow database. Root reads it, and nobody else may.
	PasswordFile() string
	// RegularUIDs is the lowest and the highest uid that the host gives a regular (login) account, and an account
	// outside the range is a service account. It errors where the host's own setting cannot be read.
	RegularUIDs() (first, last int, err error)
	// ShebangMax is how many bytes of a script the kernel reads for its #! line. A check that read more would judge
	// words of the line that the kernel cuts off, so it is the least that every kernel of the OS reads.
	ShebangMax() int
	// Sudoers is the main sudoers file, which sudo reads first and which includes the rest. sudo-rs reads the file of the
	// same name with "-rs" after it in its place, when that file is there.
	Sudoers() string
	// SecurePath is the PATH that tlmaccess's sudoers drop-ins give their commands, in order: the OS's standard directories
	// of programs, which only root may change. A directory of it that someone else can change leaves out every sudo
	// command.
	SecurePath() []string
	// RootSources says where a host has files that root runs and sockets that start things as root.
	RootSources() RootSources

	// CreateAccount makes a login account (home directory, a shell, no usable password).
	CreateAccount(name string) Argv
	// CreateProbeAccount makes the account the login probe authenticates as: no home (names.ProbeHome, which does not
	// exist), a primary group of its own name and no other group, shell as given.
	CreateProbeAccount(name, shell string) Argv
	// CreateProbeGroup makes the group that CreateProbeAccount puts the account in, which runs first. ok is false where
	// CreateProbeAccount makes that group itself.
	CreateProbeGroup(name string) (a Argv, ok bool)
	// SetProbePassword says how to give the account CreateProbeAccount made the password field "*", which sshd reads as
	// a password nobody can match and not as a locked account, which it refuses under UsePAM=no. ok is false where
	// CreateProbeAccount already did.
	SetProbePassword(name string) (a Argv, ok bool)
	// AddToGroup puts the account in the group, keeping its other groups.
	AddToGroup(account, group string) Argv
	RemoveFromGroup(account, group string) Argv
	CreateSystemGroup(group string) Argv
	// ReloadSshd says how to make sshd re-read its configuration. It errors where the host has no way to, and where
	// a host file it needs cannot be examined.
	ReloadSshd() (Reload, error)
	// RevertTimer says how to arm a timer that starts apply's unit once, within the given time, and names it for id, so that
	// the revert runs inside apply's confined unit. ok is false where the host has no such timer, and core then runs its own
	// watchdog.
	RevertTimer(id string, within time.Duration) (a Argv, ok bool)
	// Boot reads the boot clock and the boot's ID, which a confirm window runs on, so that no setting of the wall clock
	// holds a revert off and no reboot starts a window over. It errors where the host gives no such reading, and every
	// window is then due.
	Boot() (Boot, error)
	// LoginLog is where sshd's login lines are, and who can write them.
	LoginLog() LoginLog
	Processes() Processes
}

// ErrUnsupported is what a Processes method returns when the host has no way to answer it.
var ErrUnsupported = errors.New("platform: the host cannot answer this")

// ErrAuthFile is what ReadAuth returns when the account's auth file cannot be opened or read as the regular file of the
// size that sshd writes. Only the account that owns the file can make that of it.
var ErrAuthFile = errors.New("platform: not an auth file that sshd could have written")

type Proc struct {
	PID, PPID int
	// UID is the process's effective uid.
	UID int
	// Cmd is its argv joined by single spaces. sshd writes its role and the account into it.
	Cmd string
	// Auth is the SSH_USER_AUTH of its environment, "" for a process that has none. The owner of a process chose it, so
	// it is a claim and never a path to trust.
	Auth string
	// Cgroup is the path of its systemd cgroup, which the kernel writes and no process can edit, and "" for a process
	// with no systemd hierarchy line.
	Cgroup string
	// Start is when the process started, to the second, and with the PID it names one process. Zero is unknown.
	Start time.Time
}

// Processes reads processes, and never signals one.
type Processes interface {
	// List is every process the host has that it can read. A process that ends while it is read, or whose stat or
	// status cannot be read, is left out. An error means no list.
	List(ctx context.Context) ([]Proc, error)
	// ReadAuth reads the ExposeAuthInfo file at path as process pid sees its /tmp, a regular file of at most 64 KiB,
	// without following a link or waiting on a pipe. A missing file wraps fs.ErrNotExist, a failure that only the
	// account can cause wraps ErrAuthFile, and the host's own failures wrap neither.
	ReadAuth(ctx context.Context, pid int, path string) ([]byte, error)
}

// LoginLog is where the host reads sshd's login lines from, and exactly one of its fields is set. A line that a process
// other than sshd can write proves nothing.
type LoginLog struct {
	// JournalExes says that sshd's lines are in the systemd journal, where a line from uid 0 whose executable, as the
	// kernel reports it, is on this list is sshd's. journald resolves links, so a directory that is a link on some
	// hosts has both spellings here.
	JournalExes []string
	// File is a syslog file, an absolute path. Any local process can write to syslog, so its lines are claims and never
	// proof.
	File string
}

// RootSources are the places on a host where a file is run by root, and where a socket or a rule hands root to its user.
// A scan judges a missing path by the directory it would be made in, and counts one that cannot be read as a way into
// root.
type RootSources struct {
	// UnitDirs hold systemd's unit files, and DropInDirs the `<unit>.d` and `<type>.d` directories that add to them.
	UnitDirs, DropInDirs []string
	// Crontabs are crontab files whose lines name the user (/etc/crontab), RootCrontabs are root's own (no user column),
	// Anacrontabs are anacron's, and ScriptDirs are directories of scripts that root runs, judged as files and not parsed.
	// A directory in Crontabs stands for its files.
	Crontabs, RootCrontabs, Anacrontabs, ScriptDirs []string
	// CommandPath is the default PATH of systemd and of cron, together, on which a command named without a directory is
	// found.
	CommandPath []string
	// Sockets are the container runtimes' sockets, whose holder can start a container as root.
	Sockets []string
	Doas    []string
}

// Reload is how to make a running sshd read its configuration again. A host whose sshd starts on the first connection
// (a systemd socket unit) has nothing to reload until then, so the platform also says how to find out.
type Reload struct {
	Argv Argv
	// Running exits 0 while the process Argv signals is up. A zero value means the platform has no such query, and
	// Argv runs unconditionally.
	Running Argv
	// Standby exits 0 while something will start sshd on the next connection. A zero value means nothing does.
	Standby Argv
}

var ErrSshdDown = errors.New("platform: sshd is neither running nor socket-activated")

// Needed runs the queries through active, which reports whether a command exited 0, and says whether Argv must run:
// true while sshd is running, false while only its socket is listening, and ErrSshdDown when neither holds.
func (r Reload) Needed(active func(Argv) bool) (bool, error) {
	switch {
	case r.Running.Name == "", active(r.Running):
		return true, nil
	case r.Standby.Name != "" && active(r.Standby):
		return false, nil
	}
	return false, ErrSshdDown
}

var ErrUnknownVersion = errors.New("platform: interface version is not known to this core")

// Exists is whether the absolute path names something on host. Only fs.ErrNotExist means "no": a path that cannot be
// examined is an error, because guessing could pick the wrong init system or unit.
func Exists(host fs.FS, path string) (bool, error) {
	_, err := fs.Stat(host, strings.TrimPrefix(path, "/"))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// markers are the files whose presence names an appliance, on any OS: its middleware owns the accounts and sshd, so the
// plain variants must not match it.
var markers = []string{"/usr/local/bin/midclt", "/usr/bin/midclt", "/data/freenas-v1.db", "/usr/local/sbin/opnsense-shell",
	"/etc/pfSense-rc", "/usr/local/opnsense/version", "/etc/platform", "/usr/local/sbin/pfSsh.php"}

// FindMarker names the first appliance marker that exists on host, or "" if none does, and a marker that cannot be
// examined is an error. It uses Lstat, which skips the root-owned rule, because a marker's presence only makes the host
// refuse.
func FindMarker(host fs.FS) (string, error) {
	for _, m := range markers {
		_, err := fs.Lstat(host, strings.TrimPrefix(m, "/"))
		switch {
		case err == nil:
			return m, nil
		case !errors.Is(err, fs.ErrNotExist):
			return "", err
		}
	}
	return "", nil
}
