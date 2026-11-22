package accounts

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// defaultsFor is why the Defaults lines leave out every command of account ("" if they do not), naming the file and line. Lines that bind to nothing or to a user list that may hold the account count
// in file order, as both sudos apply them. A line bound to a host, a run-as user or a command leaves out every command, unless it binds to commands and sets only secure_path to securePath.
func defaultsFor(lines []defaultsLine, readErr error, account, securePath string) string {
	if readErr != nil {
		return "the sudoers files cannot be read: " + readErr.Error()
	}
	var env sudoEnv
	for _, l := range lines {
		switch {
		case l.unread:
			return l.at + " is a Defaults line that the check cannot read"
		case l.binding == '!' && setsOnly(l, "secure_path", securePath):
			continue
		case l.binding == '@' || l.binding == '>' || l.binding == '!':
			return l.at + " sets the environment of a host, a run-as user or a command, which the check does not match"
		case l.binding == ':' && !mayHold(l.list, account):
			continue
		}
		next := env.clone()
		for _, p := range l.params {
			if why := next.set(l.at, p); why != "" {
				return why
			}
		}
		// A line whose list only may hold the account may not apply, so the settings are the worse of those with the line and
		// those without it. That is how the check fails closed both ways.
		if l.binding == ':' && !surelyHolds(l.list, account) {
			next = env.worse(next)
		}
		env = next
	}
	return env.verdict()
}

func setsOnly(l defaultsLine, name, value string) bool {
	return !slices.ContainsFunc(l.params, func(p defaultsParam) bool {
		return p.name != name || p.op != "=" || p.neg || p.value != value
	})
}

func mayHold(list, account string) bool {
	for _, m := range strings.Split(list, ",") {
		if m = strings.TrimSpace(m); m == account || !names.ValidAccount(m) {
			return true
		}
	}
	return false
}

// surelyHolds is whether list holds account whatever sudo makes of it: the account is named, and every member is a plain
// account name, so that no group, alias, uid, ALL or negation can take it out again.
func surelyHolds(list, account string) bool {
	named := false
	for _, m := range strings.Split(list, ",") {
		if m = strings.TrimSpace(m); !names.ValidAccount(m) {
			return false
		} else if m == account {
			named = true
		}
	}
	return named
}

type sudoEnv struct {
	resetOff, setenvAt, exemptAt, umaskAt string
	keep, check                           map[string]string
}

func (e sudoEnv) clone() sudoEnv {
	e.keep, e.check = maps.Clone(e.keep), maps.Clone(e.check)
	return e
}

// worse is the settings that leave out what either e or o leaves out: a flag that either turns on stays on, and a word
// that either keeps stays kept.
func (e sudoEnv) worse(o sudoEnv) sudoEnv {
	first := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	e = e.clone()
	e.resetOff, e.setenvAt = first(e.resetOff, o.resetOff), first(e.setenvAt, o.setenvAt)
	e.exemptAt, e.umaskAt = first(e.exemptAt, o.exemptAt), first(e.umaskAt, o.umaskAt)
	for _, m := range []struct{ into, from *map[string]string }{{&e.keep, &o.keep}, {&e.check, &o.check}} {
		for w, at := range *m.from {
			if *m.into == nil {
				*m.into = map[string]string{}
			}
			if _, ok := (*m.into)[w]; !ok {
				(*m.into)[w] = at
			}
		}
	}
	return e
}

// set applies 1 setting of the line at, and says why the account's commands are left out ("" if they are not). A setting
// that set does not read is refused. env_check may only grow, since its filter keeps a "/" out of the locale variables,
// and umask must hold the 022 bits.
func (e *sudoEnv) set(at string, p defaultsParam) string {
	bad := at + " sets " + p.name + " in a way that the check cannot read"
	onAt := func(on bool) string {
		if on {
			return at
		}
		return ""
	}
	switch {
	case p.name == "env_reset" && p.op == "":
		e.resetOff = onAt(p.neg)
	case p.name == "setenv" && p.op == "":
		e.setenvAt = onAt(!p.neg)
	case p.name == "exempt_group" && (p.neg || p.op == "="):
		e.exemptAt = onAt(!p.neg && p.value != "")
	case p.name == "secure_path" && (p.neg || p.op == "="):
	case p.name == "umask" && p.neg:
		e.umaskAt = at
	case p.name == "umask" && p.op == "=":
		mask, err := strconv.ParseUint(p.value, 8, 32)
		if err != nil {
			return bad
		}
		e.umaskAt = onAt(mask&0o777 == 0o777 || mask&0o022 != 0o022)
	case p.name == "umask_override" && p.op == "":
	case p.name == "env_check" && p.op != "+=":
		return at + " narrows or replaces env_check, whose filter keeps a path out of the variables that the caller keeps"
	case p.name == "env_keep" && p.neg:
		e.keep = nil
	case p.name == "env_keep" && p.op == "":
		return bad
	case p.name == "env_keep" || p.name == "env_check":
		into := &e.keep
		if p.name == "env_check" {
			into = &e.check
		}
		if p.op == "=" {
			*into = nil
		}
		// A word is kept whole, "=value" or "=*" included, since sudo and sudo-rs remove a list entry only when its string
		// is the same.
		for _, v := range strings.Fields(p.value) {
			if p.op == "-=" {
				delete(*into, v)
				continue
			}
			if *into == nil {
				*into = map[string]string{}
			}
			(*into)[v] = at
		}
	default:
		return bad
	}
	return ""
}

func (e sudoEnv) verdict() string {
	switch {
	case e.resetOff != "":
		return e.resetOff + " turns env_reset off, so the caller's environment reaches the command"
	case e.setenvAt != "":
		return e.setenvAt + " turns setenv on, so the caller may set the command's environment"
	case e.exemptAt != "":
		return e.exemptAt + " sets exempt_group, whose members keep their own PATH, which then finds the programs that a command starts by name"
	case e.umaskAt != "":
		return e.umaskAt + " lets a command's umask lack the 022 bits, so others may change the files that it writes"
	}
	keepVars, checkVars := notInert(e.keep), notInert(e.check)
	if len(keepVars)+len(checkVars) == 0 {
		return ""
	}
	var kept []string
	for _, v := range keepVars {
		kept = append(kept, fmt.Sprintf("%s keeps the caller's %q", e.keep[v], v))
	}
	for _, v := range checkVars {
		kept = append(kept, fmt.Sprintf("%s keeps the caller's %q", e.check[v], v))
	}
	why := strings.Join(kept, "; ") + "; the check does not know them to be inert"
	if len(keepVars) > 0 {
		// The host's owner adds the line: tilism's drop-ins never change the host's own env_keep. It comes after every line that
		// keeps them because sudo applies the lines in file order.
		why += fmt.Sprintf(". Add Defaults env_keep -= %q after every line that keeps them, a Defaults:user line or a drop-in too, to remove those", strings.Join(keepVars, " "))
	}
	if len(checkVars) > 0 {
		// No -= line is offered for env_check, since set refuses every line that narrows it.
		why += ". A variable that env_check keeps stays kept by a -= line, and is cleared only by removing its env_check line"
	}
	return why
}

func notInert(kept map[string]string) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(kept)), inert)
}

// inertVars are the variables that a command may keep from the caller's environment, since none of them can choose the
// code it runs. TZ is not here: sudo-rs keeps it without the zoneinfo filter that env_check applies, so it would name a
// file that libc opens.
var inertVars = map[string]bool{
	// Locale names, which env_check drops when the value holds a "/" or a "%", so that they name no locale file or message
	// catalog.
	"LANG": true, "LANGUAGE": true, "LINGUAS": true,
	// Terminal type names, under the same filter, which choose no terminfo directory.
	"TERM": true, "COLORTERM": true,
	// The X display and its cookie file choose the screen that a program draws on and not what it runs.
	"DISPLAY": true, "XAUTHORITY": true, "XAUTHORIZATION": true,
	// ls's colours. COLORS names a dircolors file on RHEL, a path that holds no code.
	"COLORS": true, "LS_COLORS": true,
	"HOSTNAME": true,
	// The Kerberos ticket cache holds credentials and not code (KRB5_CONFIG, which can load plugins, is not here).
	"KRB5CCNAME":   true,
	"_XKB_CHARSET": true,
	// The length of the shell's history, which each shell that reads it parses as a plain number and does not evaluate.
	"HISTSIZE": true,
	"USERNAME": true,
}

// inert is whether keeping word, a variable or a pattern ending in "*", keeps only inertVars and the locale's LC_
// variables. A value pattern after "=" only narrows what is kept, so it is not read.
func inert(word string) bool {
	v, _, _ := strings.Cut(word, "=")
	prefix, wild := strings.CutSuffix(v, "*")
	switch {
	case strings.Contains(prefix, "*"):
		return false
	case strings.HasPrefix(prefix, "LC_"):
		return true
	}
	return !wild && inertVars[v]
}
