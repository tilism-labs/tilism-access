// Package lockouttest answers the programs that package lockout runs as a host whose sshd and accounts let every login
// in, for tests. It must never be linked into a shipped binary, so only _test.go files import it.
package lockouttest

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
)

const defaults = "permitrootlogin prohibit-password\npubkeyauthentication yes\nauthenticationmethods any\nforcecommand none\n" +
	"maxsessions 10\nchrootdirectory none\npermittty yes\n"

// Answer is what such a host answers c with, and ok is false for a command that lockout does not run. `getent passwd`
// gives each account uid 1000 and /bin/sh, and `id -G` gid 1000.
func Answer(c runner.Cmd) (out []byte, ok bool, err error) {
	switch {
	case c.Name == "sshd" && len(c.Args) == 5 && c.Args[0] == "-T":
		out, err := sshdT(c.Args[2])
		return out, true, err
	case c.Name == "getent" && len(c.Args) > 1 && (c.Args[0] == "passwd" || c.Args[0] == "group"):
		var b []byte
		for _, k := range c.Args[1:] {
			if c.Args[0] == "passwd" {
				b = fmt.Appendf(b, "%s:x:1000:1000::/home/%[1]s:/bin/sh\n", k)
			} else {
				b = fmt.Appendf(b, "g%s:x:%[1]s:\n", k)
			}
		}
		return b, true, nil
	case c.Name == "id" && len(c.Args) == 2 && c.Args[0] == "-G":
		return []byte("1000\n"), true, nil
	}
	return nil, false, nil
}

func sshdT(config string) ([]byte, error) {
	cfg, err := os.ReadFile(config) //nolint:gosec // G304: the candidate config that the check under test wrote
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for line := range strings.SplitSeq(string(cfg), "\n") {
		staged, ok := strings.CutPrefix(line, "Include ")
		if !ok || !strings.HasPrefix(path.Base(staged), runner.CheckFilePrefix) {
			continue
		}
		drop, err := os.ReadFile(staged) //nolint:gosec // G304: the staged drop-in that the candidate names
		if err != nil {
			return nil, err
		}
		for l := range strings.SplitSeq(string(drop), "\n") {
			if k, args, err := sshdconf.Directive(l); err == nil && k != "" {
				b.WriteString(k + " " + args + "\n")
			}
		}
	}
	return []byte(b.String() + defaults), nil
}
