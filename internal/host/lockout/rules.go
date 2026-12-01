package lockout

import (
	"cmp"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// finding is why sshd or an account's login shell turns a login away, and the lowercase sshd keyword whose line decides
// it, "" for the login shell. The zero finding is a login that the rule lets in.
type finding struct{ why, keyword string }

// refusal says why OpenSSH's allowed_user and auth_root_allowed would turn a key login of a away, or the zero finding.
// A login with tilism's admin lines forces no command, so forced-commands-only refuses it as no does. The groups and
// the shell of an account that the host does not have yet are not judged.
func (c Checker) refusal(t map[string][]string, a account, from client) finding {
	if v := t["permitrootlogin"]; a.root && len(v) > 0 && (v[0] == "no" || v[0] == "forced-commands-only") {
		return finding{"PermitRootLogin " + v[0] + " turns its key logins away", "permitrootlogin"}
	}
	if v := t["pubkeyauthentication"]; len(v) > 0 && v[0] == "no" {
		return finding{"PubkeyAuthentication no turns its key logins away", "pubkeyauthentication"}
	}
	useDNS := value(t, "usedns") == "yes"
	listed := func(deny bool) func(string) bool {
		return func(p string) bool {
			u, host := userPart(p)
			return match(u, a.name) && (host == "" || from.holds(host, deny, useDNS))
		}
	}
	if slices.ContainsFunc(t["denyusers"], listed(true)) {
		return finding{"DenyUsers names it", "denyusers"}
	}
	if l := t["allowusers"]; len(l) > 0 && !slices.ContainsFunc(l, listed(false)) {
		return finding{"AllowUsers does not list it", "allowusers"}
	}
	if a.unmade {
		return finding{}
	}
	if anyGroup(t["denygroups"], a.groups) {
		return finding{"DenyGroups names a group that it is in", "denygroups"}
	}
	if l := t["allowgroups"]; len(l) > 0 && !anyGroup(l, a.groups) {
		return finding{"AllowGroups lists none of its groups", "allowgroups"}
	}
	if chroot := value(t, "chrootdirectory"); chroot == "" || chroot == "none" {
		return finding{why: c.shellRefusal(a.shell)}
	}
	return finding{}
}

func (c Checker) shellRefusal(shell string) string {
	switch fi, err := fs.Stat(c.Config.FS, strings.TrimPrefix(cmp.Or(shell, "/bin/sh"), "/")); {
	case errors.Is(err, fs.ErrNotExist):
		return "its login shell is not there"
	case err == nil && (!fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0):
		return "its login shell is not an executable file"
	}
	return ""
}

// ShellProblem says why shell, the login shell of an account, gives a person who logs in to it no shell, or "": it is not
// there, it is not an executable file, or it ends every login.
func (c Checker) ShellProblem(shell string) string {
	if why := c.shellRefusal(shell); why != "" {
		return why
	}
	if endsAtOnce(shell) {
		return shellEnds
	}
	return ""
}

const shellEnds = "its login shell ends every login"

// userPart splits an AllowUsers or DenyUsers entry at its last `@`, as match_user does. A host part of `*` holds for every
// client, so it is no host part.
func userPart(entry string) (user, host string) {
	i := strings.LastIndexByte(entry, '@')
	switch {
	case i < 0:
		return entry, ""
	case entry[i+1:] == "*":
		return entry[:i], ""
	}
	return entry[:i], entry[i+1:]
}

func anyGroup(list, groups []string) bool {
	return slices.ContainsFunc(list, func(p string) bool {
		return slices.ContainsFunc(groups, func(g string) bool { return match(p, g) })
	})
}

// match is OpenSSH's match_pattern: only `*` and `?` are special, so a leading `!` is a character like any other.
func match(pattern, s string) bool {
	for pattern != "" {
		switch pattern[0] {
		case '*':
			pattern = strings.TrimLeft(pattern, "*")
			for i := range len(s) + 1 {
				if match(pattern, s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
		default:
			if s == "" || s[0] != pattern[0] {
				return false
			}
		}
		pattern, s = pattern[1:], s[1:]
	}
	return s == ""
}

// trap says why the logins of a that sshd lets in would not reach it, or the zero finding. A ForceCommand on an account
// that is not the owner's is the host's own restriction and stays, and the command is not named, since a command line can
// hold a secret.
func (c Checker) trap(t map[string][]string, a account, owner bool) finding {
	if endsAtOnce(a.shell) {
		return finding{why: shellEnds}
	}
	if fc := value(t, "forcecommand"); fc != "" && fc != "none" {
		forced := func(why string) finding { return finding{why, "forcecommand"} }
		switch prog := program(fc); {
		case endsAtOnce(prog):
			return forced("ForceCommand runs a program that ends every login")
		case path.IsAbs(prog) && c.missing(prog):
			return forced("ForceCommand runs a program that is not there")
		case owner:
			return forced("ForceCommand keeps it from a shell, which every way in of the owner's must reach")
		}
	}
	switch chroot := value(t, "chrootdirectory"); {
	case value(t, "maxsessions") == "0":
		return finding{"MaxSessions 0 lets no login open a session", "maxsessions"}
	case chroot != "" && chroot != "none":
		return finding{"ChrootDirectory keeps its logins from the host's shell and files", "chrootdirectory"}
	case value(t, "permittty") == "no":
		return finding{"PermitTTY no gives its logins no terminal", "permittty"}
	}
	if m := t["authenticationmethods"]; len(m) > 0 && !slices.Contains(m, "publickey") && !slices.Contains(m, "any") {
		return finding{"AuthenticationMethods asks for more than its key", "authenticationmethods"}
	}
	return finding{}
}

func value(t map[string][]string, k string) string { return strings.Join(t[k], " ") }

// program is the program that a ForceCommand runs. sshd hands the command's raw text to the account's shell with -c, so
// the program is its first word as sh reads it, with the quotes and backslashes taken out.
func program(command string) string {
	var b strings.Builder
	word := false
	for i := 0; i < len(command); i++ {
		switch ch := command[i]; {
		case ch == ' ' || ch == '\t':
			if word {
				return b.String()
			}
		case ch == '\'':
			word = true
			end := strings.IndexByte(command[i+1:], '\'')
			if end < 0 {
				end = len(command) - i - 1
			}
			b.WriteString(command[i+1 : i+1+end])
			i += end + 1
		case ch == '"':
			word = true
			for i++; i < len(command) && command[i] != '"'; i++ {
				if command[i] == '\\' && i+1 < len(command) && strings.IndexByte("\"\\$`", command[i+1]) >= 0 {
					i++
				}
				b.WriteByte(command[i])
			}
		case ch == '\\' && i+1 < len(command):
			word = true
			i++
			b.WriteByte(command[i])
		default:
			word = true
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func endsAtOnce(prog string) bool {
	switch path.Base(prog) {
	case "false", "true", "nologin":
		return true
	}
	return false
}

// missing is whether the host has no file at the absolute path prog. A path that cannot be read is not called missing,
// since it may be there.
func (c Checker) missing(prog string) bool {
	_, err := fs.Stat(c.Config.FS, strings.TrimPrefix(prog, "/"))
	return errors.Is(err, fs.ErrNotExist)
}
