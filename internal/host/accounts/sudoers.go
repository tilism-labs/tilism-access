package accounts

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// sudoersPrefix names the drop-ins this package owns, so that it removes no other file of the directory. sudo skips a
// name with a dot, and an account name has none.
const sudoersPrefix = "tlmaccess-"

func DropIns(dir string) string { return path.Join(dir, sudoersPrefix+"*") }

const sudoersHeader = "# managed by tlmaccess-apply\n"

// cmndSpec is what the drop-in puts in front of each command. CWD=/ runs the command in / and refuses sudo's -D, so the
// caller never chooses its working directory, and it is written for each command because sudo-rs does not inherit
// options from the command before.
const cmndSpec = "CWD=/ NOPASSWD: "

// sudoers is the drop-in of an account: its exact commands, each behind cmndSpec, after 1 Defaults line bound to them
// that sets secure_path to securePath, so the caller's PATH never reaches them. There is no Defaults line for the
// account, because it would reach the host's own rules for every command.
func (a Access) sudoers(account, securePath string) string {
	var b strings.Builder
	var programs []string
	for _, c := range a.commands() {
		program, _, _ := strings.Cut(c, " ")
		programs = addNew(programs, program)
	}
	if len(programs) == 0 {
		return ""
	}
	slices.Sort(programs)
	fmt.Fprintf(&b, "%sDefaults!%s secure_path=\"%s\"\n", sudoersHeader, strings.Join(programs, ", "), securePath)
	line := func(runAs string, commands []string) {
		if len(commands) == 0 {
			return
		}
		rendered := make([]string, len(commands))
		for i, c := range commands {
			rendered[i] = cmndSpec + sudoersCommand(c)
		}
		fmt.Fprintf(&b, "%s ALL=(%s) %s\n", account, runAs, strings.Join(rendered, ", "))
	}
	line("root", a.Sudo)
	for _, u := range slices.Sorted(maps.Keys(a.SudoAs)) {
		line(u, a.SudoAs[u])
	}
	return b.String()
}

// heldBy is the part of a that current, the text of an account's drop-in, already allows. Only a text that sudoers would
// render byte for byte counts, since any other may allow anything, so the result is never wider than current and is safe
// to install in its place.
func (a Access) heldBy(account, current, securePath string) Access {
	listed := parseDropIn(account, current)
	if listed.sudoers(account, securePath) != current {
		return Access{}
	}
	keep := func(have, commands []string) []string {
		return slices.DeleteFunc(slices.Clone(commands), func(c string) bool { return !slices.Contains(have, sudoersCommand(c)) })
	}
	kept := Access{Sudo: keep(listed.Sudo, a.Sudo)}
	for _, u := range slices.Sorted(maps.Keys(a.SudoAs)) {
		if cmds := keep(listed.SudoAs[u], a.SudoAs[u]); len(cmds) > 0 {
			if kept.SudoAs == nil {
				kept.SudoAs = map[string][]string{}
			}
			kept.SudoAs[u] = cmds
		}
	}
	return kept
}

// parseDropIn reads the commands that the lines of text give the account, as Access.sudoers writes them. It skips
// whatever else it meets, so such a text parses to less than it says and heldBy's round trip refuses it.
func parseDropIn(account, text string) Access {
	var a Access
	for _, line := range strings.Split(text, "\n") {
		rest, isLine := strings.CutPrefix(line, account+" ALL=(")
		runAs, list, hasList := strings.Cut(rest, ") ")
		if !isLine || !hasList {
			continue
		}
		var commands []string
		for _, c := range strings.Split(list, ", ") {
			if c, ok := strings.CutPrefix(c, cmndSpec); ok && strings.HasPrefix(c, "/") && !strings.Contains(c, `\`) {
				commands = append(commands, c)
			}
		}
		if runAs == "root" {
			a.Sudo = append(a.Sudo, commands...)
			continue
		}
		if a.SudoAs == nil {
			a.SudoAs = map[string][]string{}
		}
		a.SudoAs[runAs] = append(a.SudoAs[runAs], commands...)
	}
	return a
}

// sudoersCommand is the command as sudoers must read it. sudoers reads a bare command as the command with any
// arguments, so the empty argument `""` is written to pin a command that allows none.
func sudoersCommand(command string) string {
	if !strings.Contains(command, " ") {
		return command + ` ""`
	}
	return command
}

// rootSudoers is the root account's drop-in: every command, with NOPASSWD on the line itself. It does not let anyone log
// in as the account: its password is locked, it has no key file, and sshd takes only a certificate from an admin or
// delegate key for it.
func rootSudoers(account string) string {
	return fmt.Sprintf("%sDefaults:%s !requiretty\n%s ALL=(ALL) NOPASSWD: ALL\n", sudoersHeader, account, account)
}
