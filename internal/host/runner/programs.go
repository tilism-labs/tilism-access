package runner

import (
	"fmt"
	"path"
	"regexp"
	"slices"

	tlinux "github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	tlnames "github.com/tilism-labs/tilism-access/internal/names"
)

// program is a program root may run, with the argument lists it may run with, and a new entry or form needs a security
// review. A word that carries data never starts with "-" in any pattern, so a value parsed from a bundle or a pid file
// cannot be read as an option.
type program struct {
	name string
	argv shape
	// neverRun marks a program listed only so that a signal can name it (Host.Kill); no caller starts it.
	neverRun bool
}

func signalTarget(name string) program { return program{name: name, argv: never, neverRun: true} }

// stdinPins say what a program may read on standard input, by name. A program with no pin here is given no standard
// input at all.
var stdinPins = map[string]stdinPin{
	"chpasswd":     fixedStdin(tlnames.ProbeAccount + ":*\n"),
	"systemd-run":  oneShotStdin,
	"sshd":         connectionStdin,
	"tlmaccess-ca": caStartStdin,
}

const (
	nologin   = `(?:/bin/false|/usr/sbin/nologin|/sbin/nologin)`
	shell     = `(?:/bin/sh|/bin/bash|` + nologin + `)`
	id        = `[A-Za-z0-9][A-Za-z0-9_-]*`
	ownUnit   = `(?:tlmaccess-apply\.(?:service|path|timer)|tlmaccess-revert-` + id + `\.timer)`
	caUnit    = `tlmaccess-ca\.service`
	sshUnit   = `sshd?\.service`
	sshSocket = `sshd?\.socket`
	sshInit   = `(?:sshd?|openssh)`
	// sshdConf is the system sshd config. sshd echoes a line it cannot parse, so `-f` never takes a file that a root-owned
	// directory holds for another reason (/etc/shadow).
	sshdConf = `(?:/etc/ssh/sshd_config|/usr/local/etc/ssh/sshd_config)`
)

var probeHome = regexp.QuoteMeta(tlnames.ProbeHome)

var (
	sshdArgv       = anyOf(exact(`-t`, `-t -f @check`, `-T -f `+sshdConf+` -C @conn`, `-T -f @check -C @conn`), sshdProbe)
	sshKeygenArgv  = anyOf(exact(`-Q -l -f @safe`, `-y -f @path`, `-k -f @safe -z [0-9]+ @path`), keygenQuery)
	systemdRunArgv = anyOf(exact(`--quiet --collect --on-active=[0-9]+s -p AccuracySec=1s --unit=tlmaccess-revert-`+id+` systemctl start tlmaccess-apply\.service`), systemdOneShot)
	serviceArgv    = exact(sshInit + ` reload`)
)

var (
	allPrograms = []program{
		{name: "sshd", argv: sshdArgv},
		{name: "ssh-keygen", argv: sshKeygenArgv},
		{name: "getent", argv: anyOf(exact(`(?:passwd|group|shadow)`, `(?:passwd|group|shadow) @user`), getentKeys)},
		{name: "id", argv: exact(`-(?:nG|Gn|G) @user`)},
		{name: "visudo", argv: exact(`-cf @safe`, `-V`)},
		{name: "sudo", argv: exact(`-n -l -U @user`)},
		{name: "tlmaccess-apply", argv: exact(`watchdog -id ` + id)},
	}

	linuxPrograms = []program{
		{name: "useradd", argv: exact(`-m -s `+shell+` -p \* @acct`, `-r -M -U -d `+probeHome+` -s `+nologin+` -p \* @acct`)},
		{name: "usermod", argv: exact(`-aG @acct @acct`)},
		{name: "chpasswd", argv: exact(`-e`)},
		{name: "groupadd", argv: exact(`--system @acct`)},
		{name: "gpasswd", argv: exact(`-d @acct @acct`)},
		{name: "adduser", argv: exact(`-D -s `+shell+` @acct`, `-S -D -H -h `+probeHome+` -s `+nologin+` -G @acct @acct`)},
		{name: "addgroup", argv: exact(`@acct @acct`, `-S @acct`)},
		{name: "delgroup", argv: exact(`@acct @acct`)},
		// Only tilism's own units are started, enabled or shown, the routine CA's is shown, and sshd's is reloaded and asked
		// about. A scope can hold sshd's listener, so Enforce kills a logind session's scope only when no other root process
		// in it runs sshd's file.
		{name: "systemctl", argv: exact(`daemon-reload`, `(?:start|reset-failed) `+ownUnit, `start --no-block `+ownUnit, `(?:enable|disable) --now `+ownUnit,
			`show -p ActiveState --value `+ownUnit, `show -p ActiveState -p Result `+caUnit, `reload `+sshUnit, `is-active --quiet (?:`+sshUnit+`|`+sshSocket+`)`,
			`kill --signal=SIGKILL session-c?[0-9]+\.scope`)},
		{name: "systemd-run", argv: systemdRunArgv},
		{name: "rc-service", argv: exact(sshInit + ` (?:status|reload)`)},
		{name: "service", argv: serviceArgv},
		{name: "journalctl", argv: journalctlArgv},
		// The routine CA's root modes, each of which runs its own steps with its own fixed tools. Only --start reads standard
		// input, which stdinPins caps, and --apply-holds-lock says apply holds its state lock, so the CA takes none.
		{name: "tlmaccess-ca", argv: exact(`--keygen`, `--start`, `--stop`, `--uninstall --apply-holds-lock`, `--installed`)},
		signalTarget("sshd-session"),
	}

	freebsdPrograms = []program{
		{name: "pw", argv: exact(`useradd -n @acct -m -s `+shell+` -h -`, `useradd -n @acct -d `+probeHome+` -s `+nologin+` -g @acct -h -`, `groupmod @acct -(?:m|d) @acct`, `groupadd -n @acct`)},
		{name: "ps", argv: exact(`-axww -o pid=,ppid=,uid=,command=`)},
		{name: "service", argv: serviceArgv},
		// getfacl reads no file, so the entry may be anywhere, and -h reads a link's own ACL.
		{name: "getfacl", argv: exact(`-hnq @path`)},
	}

	opnsensePrograms = []program{
		{name: "configctl", argv: exact(`openssh restart`)},
		{name: "sockstat", argv: exact(`-46l -P tcp`)},
	}
)

// Where a name is looked for, in order. The first directory that holds a usable copy wins, and the PATH is never
// consulted, since it belongs to whoever started the process.
var (
	linuxDirs   = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	freebsdDirs = []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"}
	// OPNsense's sshd, ssh-keygen and sudo are the ports' ones, so a base tool of another version must not stand in for
	// them.
	opnsenseDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
)

// LinuxToolDirs is linuxDirs for packaging/install.sh, which looks for rc-service in the same directories, in the same
// order.
func LinuxToolDirs() []string { return slices.Clone(linuxDirs) }

func linuxProgramDirs() map[string][]string {
	var dirs []string
	for _, exe := range tlinux.SshdExes() {
		if d, base := path.Split(exe); base == "sshd-session" && !slices.Contains(dirs, path.Clean(d)) {
			dirs = append(dirs, path.Clean(d))
		}
	}
	return map[string][]string{"sshd-session": dirs}
}

var opnsenseMarkers = []string{"/usr/local/opnsense/version", "/usr/local/sbin/opnsense-shell"}

type tools struct {
	programs    []program
	dirs        []string
	programDirs map[string][]string
}

func linuxTools() tools {
	return tools{append(append([]program{}, allPrograms...), linuxPrograms...), linuxDirs, linuxProgramDirs()}
}

func freebsdTools(opnsense bool) tools {
	t := tools{programs: append(append([]program{}, allPrograms...), freebsdPrograms...), dirs: freebsdDirs}
	if opnsense {
		t.programs = append(t.programs, opnsensePrograms...)
		t.dirs = opnsenseDirs
	}
	return t
}

func shapeOf(name string) shape {
	for _, set := range [][]program{allPrograms, linuxPrograms, freebsdPrograms, opnsensePrograms} {
		for _, p := range set {
			if p.name == name {
				return p.argv
			}
		}
	}
	return nil
}

// Listed is nil when some platform's list has name, and an error wrapping ErrNotAllowed otherwise. Fakes that stand in
// for Host use it, so that a test cannot pass with a name that production refuses everywhere.
func Listed(name string) error {
	if shapeOf(name) == nil {
		return refusal(name)
	}
	return nil
}

// CheckArgv is Listed, and then nil when some platform's shape for name permits args, and an error wrapping ErrBadArgv
// otherwise. path resolves a listed name, for the one shape that names a program.
func CheckArgv(name string, args []string, path func(string) (string, error)) error {
	if err := Listed(name); err != nil {
		return err
	}
	return checkArgv(shapeOf(name), name, args, path)
}

func checkArgv(s shape, name string, args []string, path pathFunc) error {
	if !s(args, path) {
		return fmt.Errorf("%w: %s %q", ErrBadArgv, name, args)
	}
	return nil
}
