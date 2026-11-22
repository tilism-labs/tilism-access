package policy

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// shellKinds is the 1 list of programs that can open a shell, run another program, write any file or change any file's mode
// when a role may run them with sudo. The service-edit kind has no names, because [shellKind] finds it by the arguments of
// systemctl.
var shellKinds = []struct {
	kind   string
	allows string
	names  []string
}{
	{"editor", "can open a shell and write any file", []string{"vi", "vim", "view", "vimdiff", "nvim", "nano", "pico", "ed", "ex", "emacs", "joe", "micro", "rvim", "rview", "sudoedit"}},
	{"pager", "can open a shell", []string{"less", "more", "most", "man", "pg", "pager"}},
	{"interpreter", "can open a shell and run any code", []string{"python", "perl", "ruby", "irb", "node", "nodejs", "php", "lua", "luajit", "tclsh", "wish", "expect", "gdb", "awk",
		"gawk", "mawk", "nawk", "r", "rscript", "java", "julia", "jshell", "pwsh", "sqlite3", "psql", "mysql"}},
	{"runner", "can run any program, a shell included", []string{"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "env", "nice", "nohup", "timeout", "xargs", "strace",
		"ltrace", "script", "setsid", "su", "sudo", "chroot", "unshare", "nsenter", "runuser", "watch", "time", "ionice", "taskset", "stdbuf",
		"flock", "rlwrap", "parallel", "ssh-agent", "xterm", "screen", "tmux", "run-parts"}},
	{"tool", "can write any file or run another program", []string{"find", "tar", "zip", "rsync", "scp", "sftp", "ssh", "git", "make", "cpio", "tcpdump", "nmap", "sed", "apt", "apt-get", "dpkg",
		"pip", "npm", "gem", "docker", "podman", "kubectl", "ansible", "ansible-playbook", "mount", "dd", "tee", "cp", "mv", "install", "ftp", "wget",
		"curl", "openssl", "visudo", "crontab", "at", "systemd-run"}},
	{"file-mode", "can change the mode or the owner of any file", []string{"chmod", "chown"}},
	{"service-edit", "can open an editor, and so a shell, and change what a service runs", nil},
}

func allows(kind string) string {
	for _, row := range shellKinds {
		if row.kind == kind {
			return row.allows
		}
	}
	return ""
}

// systemdTools start a pager, in which `!sh` opens a shell, unless they are told --no-pager, and printingVerbs are the
// subcommands that print through it.
var (
	systemdTools  = []string{"systemctl", "journalctl", "loginctl", "machinectl", "busctl"}
	printingVerbs = []string{"status", "cat", "show", "list-units", "list-unit-files", "list-timers", "list-sockets", "help"}
)

// shellKind judges the program's name and its fixed arguments, because sudoers lets a command with no arguments take any. Case
// is folded because a case-insensitive file system runs /usr/bin/VIM as vim.
func shellKind(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	name, args := strings.ToLower(path.Base(fields[0])), fields[1:]
	if slices.Contains(systemdTools, name) {
		switch {
		case name == "systemctl" && slices.Contains(args, "edit"):
			return "service-edit"
		case slices.Contains(args, "--no-pager"):
			return ""
		case len(args) == 0 || name == "journalctl" || slices.ContainsFunc(args, func(a string) bool { return slices.Contains(printingVerbs, a) }):
			return "pager"
		}
		return ""
	}
	for _, candidate := range []string{name, strings.TrimRight(name, "0123456789."), strings.SplitN(name, ".", 2)[0]} {
		for _, row := range shellKinds {
			if slices.Contains(row.names, candidate) {
				return row.kind
			}
		}
	}
	return ""
}

// Escape identifies 1 flagged sudo command as the grants document of 1 server holds it, and it is what a dismissal hides. Every
// part is in it, so that psql dismissed as postgres never hides psql as root.
type Escape struct {
	Host string `json:"host"`
	Role string `json:"role"`
	// RunAs is the user of the role's sudo_as entry, or empty for root.
	RunAs   string `json:"run_as,omitempty"`
	Command string `json:"command"`
}

type escapeGroup struct {
	role, runAs, command, kind string
	line                       int
	hosts                      []string
}

func (g escapeGroup) escape(host string) Escape { return Escape{host, g.role, g.runAs, g.command} }

func (g escapeGroup) words(hosts []string) string {
	who := "root"
	if g.runAs != "" {
		who = quote(g.runAs)
	}
	return fmt.Sprintf("the sudo command %s as %s in role %s on %s", quote(g.command), who, quote(g.role), hostWords(hosts))
}

// finding names the servers that hidden does not hold a key for, so that a server that got the role after a dismissal shows
// alone. It is [Finding.Dismissed] only when hidden holds every server's key.
func (g escapeGroup) finding(hidden Dismissals) Finding {
	var shown []string
	for _, host := range g.hosts {
		if !hidden[g.escape(host)] {
			shown = append(shown, host)
		}
	}
	dismissed := len(shown) == 0
	if dismissed {
		shown = g.hosts
	}
	return Finding{Line: g.line, Warning: true, Dismissed: dismissed, Message: fmt.Sprintf("%s %s (%s)", g.words(shown), allows(g.kind), g.kind)}
}

func (f File) shellEscapes(docs []HostGrants) []escapeGroup {
	type key struct{ path, runAs, command string }
	var out []escapeGroup
	at := map[key]int{}
	for _, d := range docs {
		for r := range d.Grants.Roles.All() {
			source := f.rolePath(d.Server, r.Name)
			flag := func(runAs string, commands bundle.List[string]) {
				for _, command := range commands.All() {
					kind := shellKind(command)
					if kind == "" {
						continue
					}
					k := key{source, runAs, command}
					i, seen := at[k]
					if !seen {
						i = len(out)
						at[k] = i
						out = append(out, escapeGroup{role: r.Name, runAs: runAs, command: command, kind: kind, line: f.lineOf(source)})
					}
					out[i].hosts = append(out[i].hosts, d.Server)
				}
			}
			flag("", r.Value.Sudo)
			for u := range r.Value.SudoAs.All() {
				flag(u.Name, u.Value)
			}
		}
	}
	return out
}
