package sshconfig

import (
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

const (
	stateDir     = "ssh"
	configFile   = "config"
	declinedFile = "include-declined"
)

// maxIncludeArgs is how many arguments of the first Include [Present] resolves, because each resolution walks the file system
// and a 1 MiB file can be 1 line of half a million arguments. An argument past the cap counts as no match, which at worst
// makes the offer add a second Include.
const maxIncludeArgs = 16

func ConfigPath(state string) string { return filepath.Join(state, stateDir, configFile) }

// IncludeLines are the 2 lines for the top of ~/.ssh/config for the config at path, which has passed [CheckPath]: the
// Include, in double quotes when the path has a space, and a comment that tells the owner how to undo it.
func IncludeLines(path string) [2]string {
	return [2]string{"Include " + word(path), "# added by Tilism Access; delete both lines to undo"}
}

// Present reports whether the first line of the ssh config in raw that is not blank or a comment is an Include of path, the only
// place that puts tilism's blocks ahead of every option the owner set. A line that ssh would refuse ends the search with false.
func Present(raw []byte, home, path string) bool {
	want := localstate.Resolved(path)
	for rest := string(raw); rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		words, ok := splitLine(line)
		switch {
		case !ok:
			return false
		case len(words) == 0:
			continue
		}
		if !strings.EqualFold(words[0], "include") {
			return false
		}
		for _, arg := range words[1:min(len(words), 1+maxIncludeArgs)] {
			if localstate.Resolved(absolute(arg, home)) == want {
				return true
			}
		}
		return false
	}
	return false
}

func absolute(arg, home string) string {
	switch {
	case arg == "~":
		return home
	case strings.HasPrefix(arg, "~/"):
		return filepath.Join(home, arg[2:])
	case filepath.IsAbs(arg):
		return arg
	}
	return filepath.Join(home, ".ssh", arg)
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// splitLine splits 1 line of an ssh config into its keyword and arguments the way ssh does. ok is false for a line with
// a quote that is never closed, which ssh refuses.
func splitLine(line string) (words []string, ok bool) {
	i := skipSpace(line, 0)
	if i == len(line) || line[i] == '#' {
		return nil, true
	}
	j := i
	for j < len(line) && !isSpace(line[j]) && line[j] != '=' {
		j++
	}
	words = append(words, line[i:j])
	i = skipSpace(line, j)
	if i < len(line) && line[i] == '=' {
		i = skipSpace(line, i+1)
	}
	for i < len(line) && line[i] != '#' {
		var word strings.Builder
		for i < len(line) && !isSpace(line[i]) {
			if line[i] != '"' {
				word.WriteByte(line[i])
				i++
				continue
			}
			end := strings.IndexByte(line[i+1:], '"')
			if end < 0 {
				return nil, false
			}
			word.WriteString(line[i+1 : i+1+end])
			i += end + 2
		}
		words = append(words, word.String())
		i = skipSpace(line, i)
	}
	return words, true
}

func skipSpace(line string, i int) int {
	for i < len(line) && isSpace(line[i]) {
		i++
	}
	return i
}
