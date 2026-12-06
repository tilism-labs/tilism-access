package sshconfig

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

var ErrUnsafePath = errors.New("the path can't go in an ssh config")

// expanded is every printable byte that ssh reads as more than itself in a config path: quotes and the backslash end or
// escape a word, % and $ start a token or a variable, and * ? [ make a glob. A space is not one, because a path with a
// space is written in double quotes ([word]).
const expanded = "\"'\\%$`*?["

// word is path as 1 argument of an ssh config line: in double quotes when it has a space, the only byte that [CheckPath]
// allows and that would split it.
func word(path string) string {
	if strings.Contains(path, " ") {
		return `"` + path + `"`
	}
	return path
}

// The spellings of the host name that ssh gives a Match exec command. The owner's blocks match only the policy's host names,
// which hold no shell byte, so they pass it bare; the agent's stub matches any typed name, so it single-quotes it and keeps out
// a name that holds a single quote ([agentMatchPattern]).
const (
	nameWord       = "%n"
	quotedNameWord = "'%n'"
)

// ensureExec is the `exec` word of a Match line that runs `exe flag dir ensure NAME`, where name is [nameWord] or
// [quotedNameWord]. The single quotes around exe and dir hold because both passed [CheckPath], which refuses a quote in them.
func ensureExec(exe, flag, dir, name string) string {
	return ` exec "'` + exe + `' ` + flag + ` '` + dir + `' ensure ` + name + `"`
}

// CheckPath is the 1 rule for a path that goes into an ssh config. It refuses a path that is not absolute or that holds a
// control character, a quote, a backslash, %, $, a backtick or any of * ? [, and returns [ErrUnsafePath] wrapped.
func CheckPath(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("sshconfig: %s is not an absolute path: %w", canon.Quote([]byte(p)), ErrUnsafePath)
	}
	for i := range len(p) {
		if c := p[i]; c < 0x20 || c == 0x7f || strings.IndexByte(expanded, c) >= 0 {
			return fmt.Errorf("sshconfig: %s holds the byte %q, which ssh expands or reads as syntax in a config: %w", canon.Quote([]byte(p)), c, ErrUnsafePath)
		}
	}
	return nil
}
