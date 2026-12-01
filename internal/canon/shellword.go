package canon

import "strings"

// ShellWord is s as 1 word of a POSIX shell command line: as it is when it holds only letters, digits and `-_./:@%+=,`, and
// in single quotes otherwise, so that no byte of it is read as syntax.
func ShellWord(s string) string {
	if s != "" && !strings.ContainsFunc(s, needsQuotes) {
		return s
	}
	return ShellQuoted(s)
}

// ShellQuoted is s in single quotes as 1 word of a POSIX shell command line, whatever it holds. A single quote in s ends
// the quotes, is escaped and opens them again.
func ShellQuoted(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func needsQuotes(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	}
	return !strings.ContainsRune("-_./:@%+=,", r)
}
