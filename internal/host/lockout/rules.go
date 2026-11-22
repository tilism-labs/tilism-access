package lockout

import (
	"cmp"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// refusal says why OpenSSH's allowed_user and auth_root_allowed would turn a key login of a away, or "". A login with
// tilism's admin lines forces no command, so forced-commands-only refuses it as no does. Since sshd is asked about a
// login from loopback, an entry with a host part lists the account for AllowUsers and denies nothing for DenyUsers.
func (c Checker) refusal(t map[string][]string, a account) string {
	if v := t["permitrootlogin"]; a.root && len(v) > 0 && (v[0] == "no" || v[0] == "forced-commands-only") {
		return "PermitRootLogin " + v[0] + " turns its key logins away"
	}
	if v := t["pubkeyauthentication"]; len(v) > 0 && v[0] == "no" {
		return "PubkeyAuthentication no turns its key logins away"
	}
	if slices.ContainsFunc(t["denyusers"], func(p string) bool { u, host := userPart(p); return host == "" && match(u, a.name) }) {
		return "DenyUsers names it"
	}
	if l := t["allowusers"]; len(l) > 0 && !slices.ContainsFunc(l, func(p string) bool { u, _ := userPart(p); return match(u, a.name) }) {
		return "AllowUsers does not list it"
	}
	if anyGroup(t["denygroups"], a.groups) {
		return "DenyGroups names a group that it is in"
	}
	if l := t["allowgroups"]; len(l) > 0 && !anyGroup(l, a.groups) {
		return "AllowGroups lists none of its groups"
	}
	if chroot := value(t, "chrootdirectory"); chroot == "" || chroot == "none" {
		switch fi, err := fs.Stat(c.Config.FS, strings.TrimPrefix(cmp.Or(a.shell, "/bin/sh"), "/")); {
		case errors.Is(err, fs.ErrNotExist):
			return "its login shell is not there"
		case err == nil && (!fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0):
			return "its login shell is not an executable file"
		}
	}
	return ""
}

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

// trap says why the logins of a that sshd lets in would not reach it, or "". A ForceCommand on an account that is not
// the owner's is the host's own restriction and stays, and the command is not named, since a command line can hold a
// secret.
func (c Checker) trap(t map[string][]string, a account, owner bool) string {
	if endsAtOnce(a.shell) {
		return "its login shell ends every login"
	}
	if fc := value(t, "forcecommand"); fc != "" && fc != "none" {
		switch prog := program(fc); {
		case endsAtOnce(prog):
			return "ForceCommand runs a program that ends every login"
		case path.IsAbs(prog) && c.missing(prog):
			return "ForceCommand runs a program that is not there"
		case owner:
			return "ForceCommand keeps it from a shell, which every way in of the owner's must reach"
		}
	}
	switch chroot := value(t, "chrootdirectory"); {
	case value(t, "maxsessions") == "0":
		return "MaxSessions 0 lets no login open a session"
	case chroot != "" && chroot != "none":
		return "ChrootDirectory keeps its logins from the host's shell and files"
	case value(t, "permittty") == "no":
		return "PermitTTY no gives its logins no terminal"
	}
	if m := t["authenticationmethods"]; len(m) > 0 && !slices.Contains(m, "publickey") && !slices.Contains(m, "any") {
		return "AuthenticationMethods asks for more than its key"
	}
	return ""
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
