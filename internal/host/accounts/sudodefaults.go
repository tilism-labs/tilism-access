package accounts

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// envSettings are the Defaults settings read from the sudoers files, since sudo -l cannot show them, and what no line sets
// is taken as env_reset on and setenv off. runchroot, env_file and restricted_env_file are read only so that a line that
// sets one leaves out every command.
var envSettings = []string{"env_reset", "setenv", "env_keep", "env_check", "secure_path", "exempt_group", "umask",
	"umask_override", "runchroot", "env_file", "restricted_env_file"}

const maxIncludes = 128

// defaultsLine is 1 Defaults line of the host's sudoers files that sets 1 of envSettings. binding is 0 for a line that
// binds to nothing, or the character that starts its binding, and unread is that the line could not be read.
type defaultsLine struct {
	at      string
	binding byte
	list    string
	params  []defaultsParam
	unread  bool
}

type defaultsParam struct {
	name, op, value string
	neg             bool
}

type sudoersReader struct {
	host  fs.FS
	seen  map[string]bool
	lines []defaultsLine
}

// readSudoersDefaults is every Defaults line of the main sudoers file and its includes, in the order sudo reads them,
// that sets 1 of envSettings or cannot be read. A file that cannot be read, a missing include, a loop of includes, an
// include name that sudo would expand (%h) and a line that sudo and sudo-rs may read differently are an error, which
// leaves out every command.
func readSudoersDefaults(host fs.FS, main string) ([]defaultsLine, error) {
	main, err := mainSudoers(host, main)
	if err != nil || main == "" {
		return nil, err
	}
	r := sudoersReader{host: host, seen: map[string]bool{}}
	err = r.file(main, 0)
	return r.lines, err
}

// mainSudoers is the main sudoers file of the host's sudo, or "" when there is none. sudo-rs reads main+"-rs" in place
// of main when that file is there, so a host that has both is an error: the check cannot tell which sudo runs.
func mainSudoers(host fs.FS, main string) (string, error) {
	var have []string
	for _, p := range []string{main, main + "-rs"} {
		_, err := fs.Stat(host, strings.TrimPrefix(p, "/"))
		switch {
		case err == nil:
			have = append(have, p)
		case !errors.Is(err, fs.ErrNotExist):
			return "", err
		}
	}
	switch len(have) {
	case 0:
		return "", nil
	case 1:
		return have[0], nil
	}
	return "", fmt.Errorf("%s and %s are both there, and sudo reads the first while sudo-rs reads the second", main, have[1])
}

func (r *sudoersReader) file(p string, depth int) error {
	if depth > maxIncludes || r.seen[p] {
		return fmt.Errorf("%s is included in a loop or more than %d deep", p, maxIncludes)
	}
	r.seen[p] = true
	name := strings.TrimPrefix(p, "/")
	fi, err := fs.Stat(r.host, name)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	b, err := fs.ReadFile(r.host, name)
	if err != nil {
		return err
	}
	lines, ambiguous := logicalLines(string(b))
	if ambiguous != 0 {
		return fmt.Errorf("%s:%d is a line that sudo and sudo-rs may read differently", p, ambiguous)
	}
	for _, l := range lines {
		at := fmt.Sprintf("%s:%d", p, l.number)
		fields := strings.Fields(l.text)
		directive, target := "", ""
		if len(fields) > 0 {
			directive, target = fields[0], strings.Trim(strings.Join(fields[1:], " "), `"`)
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		switch {
		case directive == "@include" || directive == "#include":
			err = r.include(at, target, false, depth)
		case directive == "@includedir" || directive == "#includedir":
			err = r.include(at, target, true, depth)
		case strings.HasPrefix(l.text, "Defaults") && (len(l.text) == 8 || strings.ContainsRune(" \t:@>!", rune(l.text[8]))):
			if d := parseDefaults(at, l.text[8:]); d.unread || len(d.params) > 0 {
				r.lines = append(r.lines, d)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// include reads the file target, or each file of the directory target that sudo reads: in name order, and only a name
// with no "." that does not end in "~".
func (r *sudoersReader) include(at, target string, dir bool, depth int) error {
	if strings.ContainsAny(target, `%\`) {
		return fmt.Errorf("%s includes a file by a name that sudo expands, which the check does not", at)
	}
	if !dir {
		return r.file(target, depth+1)
	}
	entries, err := fs.ReadDir(r.host, strings.TrimPrefix(target, "/"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || strings.Contains(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") {
			continue
		}
		if err := r.file(path.Join(target, e.Name()), depth+1); err != nil {
			return err
		}
	}
	return nil
}

type logicalLine struct {
	text   string
	number int
}

// logicalLines splits a sudoers file into lines as sudo's lexer does, and leaves out its comments. ambiguous is the
// number of the first line that sudo and sudo-rs may read differently (0 if none is), and lines stops before it.
func logicalLines(text string) (lines []logicalLine, ambiguous int) {
	var cur strings.Builder
	start, continuing, inString := 0, false, false
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSuffix(l, "\r")
		trimmed := strings.TrimLeft(l, " \t")
		if !continuing {
			start = i + 1
			switch {
			case isInclude(trimmed) && trimmed != l:
				return lines, i + 1
			case isComment(trimmed) && !isInclude(trimmed):
				continue
			}
		} else if inString {
			l = trimmed
		}
		body := strings.TrimRight(l, " \t")
		slashes := len(body) - len(strings.TrimRight(body, `\`))
		switch {
		case slashes == 0:
			cur.WriteString(l)
			lines = append(lines, logicalLine{text: strings.TrimSpace(cur.String()), number: start})
			cur.Reset()
			continuing = false
		case slashes > 1 || strings.Contains(l, "#"):
			return lines, i + 1
		default:
			cur.WriteString(body[:len(body)-1])
			if inString = openQuote(cur.String()); !inString {
				cur.WriteByte(' ')
			}
			continuing = true
		}
	}
	if continuing {
		lines = append(lines, logicalLine{text: strings.TrimSpace(cur.String()), number: start})
	}
	return lines, 0
}

func isComment(t string) bool {
	rest, hash := strings.CutPrefix(t, "#")
	rest = strings.TrimPrefix(rest, "-")
	return hash && (rest == "" || rest[0] < '0' || rest[0] > '9')
}

func isInclude(t string) bool {
	f := strings.Fields(t)
	return len(f) > 1 && (f[0] == "#include" || f[0] == "#includedir")
}

func openQuote(s string) bool {
	open := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			open = !open
		}
	}
	return open
}

// parseDefaults reads the rest of a Defaults line after "Defaults". Only the settings of envSettings are kept, and
// a line whose settings cannot be split or named is unread.
func parseDefaults(at, rest string) defaultsLine {
	d := defaultsLine{at: at}
	if rest != "" && strings.ContainsRune(":@>!", rune(rest[0])) {
		d.binding = rest[0]
		fields := strings.Fields(rest[1:])
		n := 0
		for n < len(fields) && (n == 0 || strings.HasSuffix(fields[n-1], ",")) {
			n++
		}
		d.list = strings.Join(fields[:n], " ")
		rest = strings.Join(fields[n:], " ")
	}
	parts, ok := splitParams(rest)
	if !ok {
		return defaultsLine{at: at, unread: true}
	}
	for _, s := range parts {
		p, ok := parseParam(s)
		switch {
		case !ok:
			return defaultsLine{at: at, unread: true}
		case slices.Contains(envSettings, p.name):
			d.params = append(d.params, p)
		}
	}
	return d
}

// splitParams splits the settings of a Defaults line at each comma outside quotes and not escaped, and stops at a "#"
// that follows a space outside quotes. A "#" in the middle of a word, an unclosed quote and an escape at the end are
// not read.
func splitParams(s string) ([]string, bool) {
	var parts []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+1 == len(s) {
				return nil, false
			}
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
			continue
		case c == '"':
			quoted = !quoted
		case !quoted && c == ',':
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		case !quoted && c == '#':
			if i > 0 && s[i-1] != ' ' && s[i-1] != '\t' {
				return nil, false
			}
			i = len(s)
			continue
		}
		cur.WriteByte(c)
	}
	if quoted {
		return nil, false
	}
	parts = append(parts, cur.String())
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out, true
}

func parseParam(s string) (defaultsParam, bool) {
	var p defaultsParam
	if rest, neg := strings.CutPrefix(s, "!"); neg {
		p.name, p.neg = strings.TrimSpace(rest), true
		return p, settingName(p.name)
	}
	i := strings.IndexByte(s, '=')
	if i < 0 {
		p.name = s
		return p, settingName(p.name)
	}
	p.name, p.op, p.value = strings.TrimSpace(s[:i]), "=", strings.TrimSpace(s[i+1:])
	for _, op := range []string{"+", "-"} {
		if name, ok := strings.CutSuffix(p.name, op); ok {
			p.name, p.op = strings.TrimSpace(name), op+"="
		}
	}
	if unq, ok := strings.CutPrefix(p.value, `"`); ok {
		unq, ok = strings.CutSuffix(unq, `"`)
		if !ok {
			return p, false
		}
		p.value = strings.ReplaceAll(unq, `\"`, `"`)
	} else {
		p.value = unescape(p.value)
	}
	return p, settingName(p.name)
}

func settingName(s string) bool {
	return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz_") == ""
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
