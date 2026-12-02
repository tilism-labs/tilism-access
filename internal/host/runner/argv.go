package runner

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	tlnames "github.com/tilism-labs/tilism-access/internal/names"
)

// A shape says which argument lists a listed program may run with, since a name alone does not bound what a tool does.
// It is data beside the name in programs.go, so that a new form is a change review sees and a value parsed from
// untrusted input cannot become an option.
type shape func(args []string, path pathFunc) bool

type pathFunc func(name string) (string, error)

// named are the argument kinds a pattern writes as a whole word. A path that the tool writes, or that root judges the
// content of (@safe), must be clean and in a directory only root can replace.
var named = map[string]func(string) bool{
	"@acct": tlnames.ValidAccount, "@user": hostUser, "@conn": sshdConn,
	"@path": func(s string) bool { return rootowned.Unclean(s) == "" },
	"@safe": func(s string) bool { return safePath(s) == nil },
	// @check is a @safe path that a generation's check made (CheckFilePrefix), the only kind of file that sshd -t may read.
	"@check": func(s string) bool { return safePath(s) == nil && strings.HasPrefix(filepath.Base(s), CheckFilePrefix) },
}

const (
	// CheckFilePrefix starts the name of each file that a generation's check writes for sshd or ssh-keygen to read.
	CheckFilePrefix = ".check-"
	// MaxKRLQuery is the most key files that 1 `ssh-keygen -Q -f <KRL>` may name, which bounds the argument list.
	MaxKRLQuery = 256
	// MaxGetentKeys is the most keys that 1 `getent passwd` or `getent group` may name, which bounds the argument list.
	MaxGetentKeys = 256
)

// keygenQuery is `-Q -f <KRL> <key file>...`, with 1 to MaxKRLQuery key files. The list and every key file must be in a
// directory that only root can replace (@safe), because ssh-keygen reads the first key of each.
func keygenQuery(args []string, _ pathFunc) bool {
	if len(args) < 4 || len(args) > 3+MaxKRLQuery || args[0] != "-Q" || args[1] != "-f" {
		return false
	}
	return !slices.ContainsFunc(args[2:], func(a string) bool { return !named["@safe"](a) })
}

func getentKeys(args []string, _ pathFunc) bool {
	if len(args) < 3 || len(args) > 1+MaxGetentKeys || args[0] != "passwd" && args[0] != "group" {
		return false
	}
	return !slices.ContainsFunc(args[1:], func(a string) bool { return !hostUser(a) })
}

func hostUser(s string) bool {
	return s != "" && s[0] != '-' && !strings.ContainsAny(s, " \t\r\n\x00,")
}

// sshdConn is the `-C` argument of sshd -T: a user on the loopback address, or a user from a session with its client and
// server addresses, each address in its one spelling with no zone. No other connection field is taken.
func sshdConn(s string) bool {
	u, ok := strings.CutPrefix(s, "user=")
	if user, loopback := strings.CutSuffix(u, ",host=localhost,addr=127.0.0.1"); ok && loopback {
		return hostUser(user)
	}
	f := strings.Split(u, ",")
	if !ok || len(f) != 5 || !hostUser(f[0]) {
		return false
	}
	host, _ := strings.CutPrefix(f[1], "host=")
	addr, isAddr := strings.CutPrefix(f[2], "addr=")
	laddr, isLaddr := strings.CutPrefix(f[3], "laddr=")
	lport, isLport := strings.CutPrefix(f[4], "lport=")
	_, validPort := Port(lport)
	return isAddr && isLaddr && isLport && host == addr && oneSpelling(addr) && oneSpelling(laddr) && validPort
}

func oneSpelling(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && a.String() == s
}

// Port is s as a port from 1 to 65535, in its decimal spelling with no sign or leading zero, and false for anything else.
func Port(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return uint16(n), true
}

// exact permits the argument lists given. Each is words separated by spaces, and a word is a named kind (@acct) or a
// regexp matched against the whole argument, so a word cannot contain a space.
func exact(patterns ...string) shape {
	var alts [][]func(string) bool
	for _, p := range patterns {
		var toks []func(string) bool
		for _, w := range strings.Fields(p) {
			if n, ok := named[w]; ok {
				toks = append(toks, n)
				continue
			}
			toks = append(toks, regexp.MustCompile(`^(?:`+w+`)$`).MatchString)
		}
		alts = append(alts, toks)
	}
	return func(args []string, _ pathFunc) bool {
		return slices.ContainsFunc(alts, func(toks []func(string) bool) bool {
			return len(toks) == len(args) && fits(toks, args)
		})
	}
}

func fits(toks []func(string) bool, args []string) bool {
	for i, t := range toks {
		if !t(args[i]) {
			return false
		}
	}
	return true
}

// never permits no argument list, for a program that is listed only so that a signal can name it.
func never([]string, pathFunc) bool { return false }

func anyOf(shapes ...shape) shape {
	return func(args []string, path pathFunc) bool {
		return slices.ContainsFunc(shapes, func(s shape) bool { return s(args, path) })
	}
}

var (
	// sshdProbeOpts are the options the login probe sets with -o, other than a path. It names none that runs or loads a
	// program, and a value is 1 word, so it cannot carry a second option.
	sshdProbeOpts = regexp.MustCompile(`^(?:PidFile=none|(?:UsePAM|StrictModes|AllowUsers|AuthenticationMethods|PubkeyAuthentication)=\S+)$`)
	// sshdProbePathOpts are the options whose value is a file sshd reads, held to the same clean-path rule as any path.
	sshdProbePathOpts = regexp.MustCompile(`^(?:HostKey|AuthorizedKeysFile|RevokedKeys)=(\S+)$`)
)

func sshdProbeOpt(o string) bool {
	if m := sshdProbePathOpts.FindStringSubmatch(o); m != nil {
		return named["@path"](m[1])
	}
	return sshdProbeOpts.MatchString(o)
}

func sshdProbe(args []string, _ pathFunc) bool {
	head := []string{"-i", "-e", "-f", "/dev/null"}
	if len(args) < len(head) || !slices.Equal(args[:len(head)], head) {
		return false
	}
	for rest := args[len(head):]; len(rest) > 0; rest = rest[2:] {
		if len(rest) < 2 || rest[0] != "-o" || !sshdProbeOpt(rest[1]) {
			return false
		}
	}
	return true
}

var (
	// oneShotPinned are the properties that keep a one-shot off the network. Each must be given with exactly this
	// value, so that a builder that drops one or widens it is refused here and does not run root verbs networked.
	oneShotPinned = map[string]string{"IPAddressDeny": "any", "RestrictAddressFamilies": "AF_UNIX"}
	// oneShotExact are the properties that a one-shot may be given with exactly this value, and need not be given.
	// systemd makes and chowns whatever directory RuntimeDirectory names, so the value is pinned and not free.
	oneShotExact = map[string]string{"RuntimeDirectory": "sshd", "RuntimeDirectoryMode": "0755", "RuntimeDirectoryPreserve": "yes"}
	// oneShotFree are the other properties a confined one-shot may be given. Anything that names a program to run or an
	// identity to take (Exec*, User, Environment) is absent.
	oneShotFree = []string{"ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices", "NoNewPrivileges", "CapabilityBoundingSet",
		"SystemCallFilter", "MemoryMax", "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "ProtectKernelTunables",
		"ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups", "ProtectClock", "ProtectHostname", "ProtectProc",
		"RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute", "RestrictSUIDSGID", "RestrictRealtime", "WorkingDirectory"}
	// oneShotEnv are the variables it may set, with a value that is not empty; LD_PRELOAD and its kin are kept out.
	// systemd writes a variable to the transient unit file as a property, so hasControl holds both.
	oneShotEnv = regexp.MustCompile(`^--setenv=(?:GOMEMLIMIT|GOMAXPROCS|SUDO_USER|SUDO_UID|SUDO_GID)=\S+$`)
	oneShotArg = regexp.MustCompile(`^--unit=tlmaccess-apply-oneshot-[0-9]+\.service$`)
)

// hasControl is whether s holds a control character, which systemd would write into a transient unit's file as a line
// break or worse.
func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// oneShotRuntime is the RuntimeMaxSec of a one-shot of verb, so that a child stuck on a hung disk is ended even when the
// systemd-run that waits for it is gone. It is 40 minutes in seconds (cmd.RunTimeout), and 80 minutes for join
// (cmd.joinRunTimeout).
func oneShotRuntime(verb string) string {
	if verb == "join" {
		return "4800"
	}
	return "2400"
}

// oneShotProp is the property name p sets and whether a one-shot of verb may be given it. A value is never empty, because
// an empty value resets a systemd list, and holds no control character.
func oneShotProp(p, verb string) (key string, ok bool) {
	key, val, found := strings.Cut(p, "=")
	if !found || val == "" || hasControl(val) {
		return key, false
	}
	if key == "RuntimeMaxSec" {
		return key, val == oneShotRuntime(verb)
	}
	for _, pins := range []map[string]string{oneShotPinned, oneShotExact} {
		if want, pinned := pins[key]; pinned {
			return key, val == want
		}
	}
	if key == "WorkingDirectory" && rootowned.Unclean(val) != "" {
		return key, false
	}
	return key, slices.Contains(oneShotFree, key)
}

// systemdOneShot is a root one-shot of apply's own binary under systemd-run, confined with apply's unit properties: the
// pinned ones all present, and after `--` the resolved tlmaccess-apply followed by its verb and arguments. A join may
// lead with --pty in the place of --pipe ([OneShotOnTerminal]).
func systemdOneShot(args []string, path pathFunc) bool {
	verb, lead := oneShotVerb(args), "--pipe"
	if verb == "join" && OneShotOnTerminal(args) {
		lead = "--pty"
	}
	i := 0
	for _, f := range []string{lead, "--wait", "--quiet", "--collect"} {
		if i >= len(args) || args[i] != f {
			return false
		}
		i++
	}
	if i < len(args) && args[i] == "--pty" {
		i++
	}
	if i >= len(args) || !oneShotArg.MatchString(args[i]) {
		return false
	}
	given := map[string]bool{}
	for i++; i < len(args) && args[i] != "--"; i++ {
		if args[i] == "-p" && i+1 < len(args) {
			i++
			key, ok := oneShotProp(args[i], verb)
			if !ok {
				return false
			}
			given[key] = true
		} else if !oneShotEnv.MatchString(args[i]) || hasControl(args[i]) {
			return false
		}
	}
	for key := range oneShotPinned {
		if !given[key] {
			return false
		}
	}
	self, err := path("tlmaccess-apply")
	verbArgs := args[min(i+3, len(args)):]
	return err == nil && i+1 < len(args) && args[i] == "--" && args[i+1] == self && selfAddrsOK(verb, verbArgs) &&
		pipedJoinOK(verb, lead, verbArgs)
}

// pipedJoinOK is whether a join's one-shot under --pipe carries --code-stdout, the only shape in which a join runs off a
// terminal, so that a piped join always has a reader of its code.
func pipedJoinOK(verb, lead string, args []string) bool {
	return verb != "join" || lead != "--pipe" || slices.Contains(args, "--code-stdout")
}

// maxSelfAddrs is the most --self-addr words of a join, the most addresses that an offer holds, which
// internal/host/cmd's maxOfferAddrs is.
const maxSelfAddrs = 16

// selfAddrsOK is whether a one-shot's verb arguments hold --self-addr only in join's form: the word --self-addr followed
// by an address, at most [maxSelfAddrs] of them, and none for another verb. Another spelling is refused, since Go's flag
// package reads -self-addr and --self-addr=A as the same flag.
func selfAddrsOK(verb string, args []string) bool {
	n := 0
	for i := 0; i < len(args); i++ {
		name, _, _ := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if name != "self-addr" {
			continue
		}
		if verb != "join" || args[i] != "--self-addr" || i+1 >= len(args) {
			return false
		}
		a, err := netip.ParseAddr(args[i+1])
		if err != nil || a.String() != args[i+1] {
			return false
		}
		i++
		n++
	}
	return n <= maxSelfAddrs
}

var journalctlFlags = map[string]int{"-o": 1, "--no-pager": 0, "-q": 0, "--since": 1, "-F": 1, "--output-fields": 1, "-n": 1, "--show-cursor": 0, "--after-cursor": 1}

// journalctlArgv requires --no-pager, because a pager started as root is a way to a root shell for whoever can reach
// its terminal.
func journalctlArgv(args []string, _ pathFunc) bool {
	noPager := false
	for i := 0; i < len(args); i++ {
		name, _, inline := strings.Cut(args[i], "=")
		n, isFlag := journalctlFlags[name]
		noPager = noPager || args[i] == "--no-pager"
		switch {
		case !strings.HasPrefix(args[i], "-"):
			if !inline {
				return false
			}
		case !isFlag || (inline && (n != 1 || !strings.HasPrefix(name, "--"))):
			return false
		case !inline:
			i += n
			if i >= len(args) {
				return false
			}
		}
	}
	return noPager
}
