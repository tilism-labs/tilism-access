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

// ensureExec is the `exec` word of a Match line that runs `exe flag dir ensure %n`. Its single quotes hold because exe and dir
// passed [CheckPath], which refuses a quote in them.
func ensureExec(exe, flag, dir string) string {
	return ` exec "'` + exe + `' ` + flag + ` '` + dir + `' ensure %n"`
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
