package console

import (
	"errors"
	"strings"
)

const maxPath = 128

const DefaultPath = "/"

// ErrPath is a return path that is not a page of the console. It names no byte of the path.
var ErrPath = errors.New("console: the page is not a page of the console. It starts with 1 /, has at most 128 characters, and has no space, quote, # or \\")

// CheckPath holds path to 1 to 128 bytes of printable ASCII from 0x21 to 0x7E other than `"`, `#` and `\`, with a first byte
// `/` and a second, when there is one, that is not `/`, so it names a page of the console's own origin. Any other path is
// [ErrPath].
func CheckPath(path string) error {
	switch {
	case len(path) == 0 || len(path) > maxPath || path[0] != '/':
		return ErrPath
	case len(path) > 1 && path[1] == '/':
		return ErrPath
	case strings.ContainsFunc(path, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '#' || r == '\\' }):
		return ErrPath
	}
	return nil
}
