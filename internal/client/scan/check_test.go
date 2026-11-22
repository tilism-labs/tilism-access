package scan

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestCheckReadOnlyRefuses(t *testing.T) {
	for _, c := range []struct{ name, script string }{
		{"a command that writes", "PASSWD=$(touch /x)"},
		{"eval", "PASSWD=$(eval 'touch /x')"},
		{"dot", "PASSWD=$(. /home/u/x.sh)"},
		{"source", "PASSWD=$(source /home/u/x.sh)"},
		{"exec", "PASSWD=$(exec touch /x)"},
		{"command", "PASSWD=$(command touch /x)"},
		{"trap", "PASSWD=$(trap 'touch /x' EXIT)"},
		{"a nested sh", "PASSWD=$(sh /home/u/x.sh)"},
		{"sudo", "PASSWD=$(sudo touch /x)"},
		{"sed", "PASSWD=$(sed p /etc/passwd)"},
		{"a command word built by an expansion", "PASSWD=$(\"$X\" /x)"},
		{"a bashism", "[[ -f /etc/passwd ]] && cat -- /etc/passwd | od -An -v -tx1"},
		{"a redirection to a file", "od -An -v -tx1 >/x"},
		{"a here-document", "PASSWD=$(cat <<EOF\nx\nEOF\n)"},
		{"a function definition", "f() { :; }"},
		{"a subshell", "( cat -- /etc/passwd ) | od -An -v -tx1"},
		{"a command in the background, which could write after the end head", "cat -- /etc/passwd | od -An -v -tx1 &"},
		{"an unquoted expansion", "cat -- $f | od -An -v -tx1"},
		{"an expansion before --", "cat \"$f\" | od -An -v -tx1"},
		{"an expansion as the value of an option that is not in the table", "head -n \"$n\" /etc/passwd | od -An -v -tx1"},
		{"an expansion as an option of sshd", "sshd -T \"$o\" | od -An -v -tx1"},
		{"a command substitution in an operand", "cat -- \"$(echo /etc/shadow)\" | od -An -v -tx1"},
		{"a command substitution in part of an assignment", "PASSWD=\"a$(touch /x)\""},
		{"arithmetic", "PASSWD=\"$((1 + 1))\""},
		{"a glob", "cat -- /etc/ssh/*.pub | od -An -v -tx1"},
		{"a tilde", "cat -- ~/.ssh/authorized_keys | od -An -v -tx1"},
		{"a backslash-escaped dash", "sort \\-o /x /etc/passwd | od -An -v -tx1"},
		{"a pattern with a glob taken off a parameter", "PASSWD=\"${p%/*}\""},
		{"a parameter that assigns", "PASSWD=\"${PATH:=/home/u/bin}\""},
		{"a positional parameter", "cat -- \"$1\" | od -An -v -tx1"},
		{"a flag that writes", "PASSWD=$(sort -o /x /etc/passwd)"},
		{"find that deletes", "PASSWD=$(find / -delete)"},
		{"find that runs a command", "PASSWD=$(find / -exec cat {} ;)"},
		{"sshd that starts a daemon", "PASSWD=$(sshd -C user=x)"},
		{"a command substitution in an unquoted operand", "cat -- $(echo /etc/shadow) | od -An -v -tx1"},
		{"hostname that sets the name", "PASSWD=$(hostname evil)"},
		{"ssh to another host", "PASSWD=$(ssh evil)"},
		{"systemctl that changes state", "PASSWD=$(systemctl restart ssh)"},
		{"tailscale that changes state", "PASSWD=$(tailscale up)"},
		{"mount that mounts", "PASSWD=$(mount /dev/sda1 /mnt)"},
		{"an awk program that is not the digest", "PASSWD=$(awk '{ print $1 > \"/x\" }' /etc/passwd)"},
		{"a command that writes host bytes to the output", "cat -- /etc/passwd"},
		{"a printf that writes host bytes to the output", "printf '=== x %s\\n' \"$u\""},
		{"od that writes characters to the output", "cat -- /etc/passwd | od -c"},
		{"stderr that reaches the output", "cat -- /etc/passwd 2>&1 >/dev/null"},
		{"a while loop that head does not feed", "cat -- /etc/passwd | while read -r u; do continue; done"},
		{"a while loop that never reads, which head cannot end", "cat -- /etc/passwd | head -n 1 | while [ -n \"$x\" ]; do continue; done"},
		{"a loop over parameters", "for f in \"$a\" \"$b\"; do continue; done"},
		{"a case pattern built by an expansion", "case \"$x\" in \"$y\") continue ;; esac"},
		{"a case on an unquoted word", "case $x in y) continue ;; esac"},
		{"an assignment before a command", "PATH=/tmp cat -- /etc/passwd | od -An -v -tx1"},
		{"an assignment to PATH that is not the collector's", "PATH=/home/u/bin"},
		{"an assignment to PATH that adds to it", "PATH=\"$PATH:/home/u/bin\""},
		{"an assignment to IFS", "IFS=:"},
		{"an assignment to ENV", "ENV=/home/u/rc"},
		{"an assignment to CDPATH", "CDPATH=/tmp"},
		{"an assignment to a variable of the loader", "LD_PRELOAD=/home/u/x.so"},
		{"an assignment to a name that the environment may export", "TMPDIR=/home/u/tmp"},
		{"read into PATH", "cat -- /etc/passwd | head -n 1 | while read -r PATH; do continue; done"},
		{"export with an assignment to PATH", "export PATH=/home/u/bin"},
		{"export of a name that is not LC_ALL", "export TMPDIR"},
		{"a loop over PATH", "for PATH in /a /b; do continue; done"},
		{"setpriv outside a timeout", `PASSWD=$(setpriv --reuid "$uid" --regid "$gid" --clear-groups -- cat -- "$p")`},
		{"a timeout with no limit", `PASSWD=$(timeout 0 setpriv --reuid "$uid" --regid "$gid" --clear-groups -- cat -- "$p")`},
		{"chroot as the literal user root", `PASSWD=$(timeout 5 chroot -u root -g "$gid" -G "$gid" / cat -- "$p")`},
		{"chroot with no -G, which keeps root's groups", `PASSWD=$(timeout 5 chroot -u "$uid" -g "$gid" / cat -- "$p")`},
		{"setpriv that runs another program", `PASSWD=$(timeout 5 setpriv --reuid "$uid" --regid "$gid" --clear-groups -- sh -- "$p")`},
	} {
		if err := CheckReadOnly(c.script); !errors.Is(err, ErrNotReadOnly) {
			t.Errorf("%s: CheckReadOnly(%q) = %v, want ErrNotReadOnly", c.name, c.script, err)
		}
	}
}

func TestCollectorIsReadOnly(t *testing.T) {
	if err := CheckReadOnly(Script()); err != nil {
		t.Error(err)
	}
}

func TestScriptTakesItsRootPathsFromPlatformData(t *testing.T) {
	script := Script()
	lists := map[string][]string{"@SUDOERS_DIRS@": sudoersDirs()}
	for _, list := range rootLists {
		lists[list.word] = union(list.of)
	}
	for word, paths := range lists {
		if len(paths) == 0 {
			t.Errorf("%s has no path", word)
		}
		if !strings.Contains(script, strings.Join(paths, " ")) {
			t.Errorf("the script does not hold the platforms' paths for %s", word)
		}
		for _, p := range paths {
			if !strings.HasPrefix(p, "/") || strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._+-") != "" {
				t.Errorf("%s holds %q, which is not a literal word of plain path characters", word, p)
			}
		}
	}
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindString(script); left != "" {
		t.Errorf("the script still holds %s", left)
	}
}

func TestCollectorRunsOnlyReadingCommandsOnAFakeHost(t *testing.T) {
	out, calls, stderr := runOnFakeHost(t, scriptOn)
	for _, bad := range []string{"not found", "shim refused"} {
		if strings.Contains(stderr, bad) {
			t.Errorf("the script ran a command that the fake host fails (%s): %s", bad, stderr)
		}
	}
	if !strings.HasSuffix(out, "=== end\n") {
		t.Errorf("the output does not end where it should: %q", out[max(0, len(out)-80):])
	}
	for _, c := range calls {
		if err := checkCommand(c.name, c.args); err != nil {
			t.Errorf("ran %s %v: %v", c.name, c.args, err)
		}
	}
}

func TestFakeHostFailsWhereARealHostWould(t *testing.T) {
	for _, c := range []struct{ name, script, want string }{
		{"stat with a second --", "stat -- -- /etc/ssh/sshd_config", "shim refused"},
		{"cat with a second --", "cat -- -- /etc/ssh/sshd_config", "shim refused"},
		{"a command that has no shim", "ls /", "not found"},
	} {
		if _, _, stderr := runOnFakeHost(t, func(string) string { return c.script + " || true\n" }); !strings.Contains(stderr, c.want) {
			t.Errorf("%s: the fake host took %q, and its stderr is %q", c.name, c.script, stderr)
		}
	}
}

func TestScriptSetsItsOwnPATH(t *testing.T) {
	if got := Script(); !strings.HasPrefix(got, "PATH='"+hostPath+"'\n") {
		t.Errorf("the script starts with %q, want the assignment of PATH", got[:min(len(got), 80)])
	}
}
