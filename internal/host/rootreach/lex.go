package rootreach

import "strings"

type segment struct {
	kind             int
	words, redirects []sword
	joined           bool
}

const (
	segCommand = iota
	segStart
	segEnd
)

const (
	toNothing = iota
	toFile
	toFD
	toHeredoc
)

// shellSegments splits a shell command line into its simple commands as sh does, with a redirection's target kept
// apart, so that run.sh>/dev/null is run.sh and /dev/null. A command substitution's commands are segments too, since
// root runs them.
func shellSegments(s, home string) []segment {
	l := shellLexer{cut: -1, home: home}
	l.run(s)
	return l.segs
}

type shellLexer struct {
	segs  []segment
	seg   segment
	word  strings.Builder
	cut   int
	in    bool
	redir int
	home  string
}

func (l *shellLexer) run(s string) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			if i++; i < len(s) && s[i] != '\n' {
				l.lit(s[i])
			}
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				end = len(s) - i - 1
			}
			l.in = true
			l.word.WriteString(s[i+1 : i+1+end])
			i += end + 1
		case c == '"':
			i = l.double(s, i+1)
		case c == '$' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"'):
			i = l.translated(s, i)
		case c == '$' || c == '`':
			i = l.expansion(s, i)
		case c == '~' && !l.in && l.home != "" && (i+1 == len(s) || strings.IndexByte("/ \t;&|()<>\n", s[i+1]) >= 0):
			l.word.WriteString(l.home)
			l.in = true
		case c == 0 || c == '*' || c == '?' || c == '[' || (c == '~' && !l.in):
			l.mark()
			l.lit(c)
		case c == '#' && !l.in:
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t':
			l.end()
		case c == '>' || c == '<' || (c == '&' && i+1 < len(s) && s[i+1] == '>'):
			i = l.redirect(s, i)
		case c == '(':
			l.group(segStart)
		case c == ')':
			l.group(segEnd)
		case c == '|' || (c == '&' && i+1 < len(s) && s[i+1] == '&'):
			l.split()
			l.seg.joined = true
			if i+1 < len(s) && s[i+1] == '&' {
				i++
			}
		case strings.IndexByte(";&\n", c) >= 0:
			l.split()
		default:
			l.lit(c)
		}
	}
	l.split()
}

func (l *shellLexer) double(s string, i int) int {
	l.in = true
	for ; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			return i
		case c == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0:
			if i++; s[i] != '\n' {
				l.lit(s[i])
			}
		case c == '$' || c == '`':
			i = l.expansion(s, i)
		case c == 0:
			l.mark()
			l.lit(c)
		default:
			l.lit(c)
		}
	}
	return i
}

func (l *shellLexer) expansion(s string, i int) int {
	l.mark()
	end, inner := i, ""
	switch {
	case s[i] == '`':
		if end = strings.IndexByte(s[i+1:], '`') + i + 1; end == i {
			end = len(s) - 1
		}
		inner = s[i+1 : max(end, i+1)]
	case strings.HasPrefix(s[i:], "$(("):
		end = closing(s, i+1)
	case strings.HasPrefix(s[i:], "$("):
		end = closing(s, i+1)
		inner = s[i+2 : max(end, i+2)]
	case strings.HasPrefix(s[i:], "${"):
		if end = strings.IndexByte(s[i:], '}') + i; end < i {
			end = len(s) - 1
		}
	default:
		for end+1 < len(s) && (s[end+1] == '_' || validName(s[end+1:end+2])) {
			end++
		}
		if end == i && i+1 < len(s) {
			end++
		}
	}
	l.word.WriteString(s[i : end+1])
	if inner != "" {
		l.segs = append(l.segs, segment{kind: segStart})
		l.segs = append(l.segs, shellSegments(inner, l.home)...)
		l.segs = append(l.segs, segment{kind: segEnd})
	}
	return end
}

func (l *shellLexer) translated(s string, i int) int {
	l.mark()
	if s[i+1] == '"' {
		return l.double(s, i+2)
	}
	end := i + 2
	for ; end < len(s) && s[end] != '\''; end++ {
		if s[end] == '\\' {
			end++
		}
	}
	end = min(end, len(s)-1)
	l.word.WriteString(s[i : end+1])
	return end
}

func closing(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(s) - 1
}

func (l *shellLexer) redirect(s string, i int) int {
	if text := l.word.String(); l.in && l.cut < 0 && text != "" && strings.Trim(text, "0123456789") == "" {
		l.word.Reset()
		l.in = false
	}
	l.end()
	l.redir = toFile
	op := s[i]
	if op == '&' {
		i++
	}
	for i+1 < len(s) && strings.IndexByte("<>&|-", s[i+1]) >= 0 {
		switch i++; s[i] {
		case '&':
			l.redir = toFD
		case '<':
			l.redir = toHeredoc
		}
	}
	return i
}

func (l *shellLexer) lit(c byte) {
	l.word.WriteByte(c)
	l.in = true
}

func (l *shellLexer) mark() {
	if l.cut < 0 {
		l.cut = l.word.Len()
	}
	l.in = true
}

func (l *shellLexer) end() {
	if l.in {
		w := sword{text: l.word.String(), cut: l.cut}
		switch {
		case l.redir == toNothing:
			l.seg.words = append(l.seg.words, w)
		case l.redir == toFile, l.redir == toFD && strings.Trim(w.text, "0123456789-") != "":
			l.seg.redirects = append(l.seg.redirects, w)
		}
		l.redir = toNothing
	}
	l.word.Reset()
	l.cut, l.in = -1, false
}

func (l *shellLexer) split() {
	l.end()
	l.redir = toNothing
	if len(l.seg.words)+len(l.seg.redirects) > 0 {
		l.segs = append(l.segs, l.seg)
	}
	l.seg = segment{}
}

func (l *shellLexer) group(kind int) {
	l.split()
	l.segs = append(l.segs, segment{kind: kind})
}

// unitWords splits the value of a unit setting into words as systemd does. A specifier that spec does not resolve is an
// expansion, written as a NUL so that a sh -c string that it is passed to still sees one.
func unitWords(s string, spec func(byte) (string, bool)) []sword {
	return unitLex(s, spec, nil, false)[0]
}

// execCommands splits the value of an Exec line into its commands and words as systemd does. ${NAME} is replaced in any
// word but the program, $NAME that is a whole word by the words of its value, and a value with a quote or a backslash is
// left an expansion.
func execCommands(s string, spec func(byte) (string, bool), env func(string) (string, bool)) [][]sword {
	return unitLex(s, spec, env, true)
}

// unitBlanks are the characters that systemd splits a whole-word $NAME's value at, which leave out the Unicode spaces
// that strings.Fields splits at.
const unitBlanks = " \t\n\r"

// unitLex is unitWords, or with exec execCommands, which is always at least 1 command.
func unitLex(s string, spec func(byte) (string, bool), env func(string) (string, bool), exec bool) [][]sword {
	cmds := [][]sword{nil}
	var b strings.Builder
	cut, in, bare, inst := -1, false, true, false
	var quote byte
	mark := func() {
		if cut < 0 {
			cut = b.Len()
		}
	}
	end := func() {
		switch n := len(cmds) - 1; {
		case !in:
		case exec && bare && b.String() == ";":
			cmds = append(cmds, nil)
		default:
			cmds[n] = append(cmds[n], sword{text: b.String(), cut: cut, inst: inst})
		}
		b.Reset()
		cut, in, bare, inst = -1, false, true, false
	}
	// expand writes the variable at s[i] that env gives and is the index of its last character, or false when it is left
	// an expansion: in or before the program word, and in any word of a command with the : prefix.
	expand := func(i int) (int, bool) {
		cmd := cmds[len(cmds)-1]
		if env == nil || len(cmd) == 0 {
			return i, false
		}
		if flags, program := execHead(cmd); len(cmd) <= program || strings.Contains(flags, ":") {
			return i, false
		}
		if name, _, closed := strings.Cut(s[i+1:], "}"); strings.HasPrefix(name, "{") && closed {
			v, ok := env(name[1:])
			if !ok || !validName(name[1:]) {
				return i, false
			}
			b.WriteString(v)
			in, bare = true, false
			return i + len(name) + 1, true
		}
		name, _, _ := strings.Cut(strings.ReplaceAll(s[i+1:], "\t", " "), " ")
		v, ok := env(name)
		if in || quote != 0 || !ok || !validName(name) || strings.ContainsAny(v, `"'\`) {
			return i, false
		}
		for _, f := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(unitBlanks, r) }) {
			b.WriteString(f)
			in, bare = true, false
			end()
		}
		return i + len(name), true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote, in, bare = c, true, false
		case quote == 0 && (c == ' ' || c == '\t'):
			end()
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
			bare = false
		case c == '%' && i+1 < len(s):
			i++
			if v, ok := spec(s[i]); ok {
				b.WriteString(v)
			} else {
				inst = inst || (cut < 0 && v == noInstance)
				mark()
				b.WriteByte(0)
			}
		case exec && c == '$' && i+1 < len(s) && s[i+1] == '$':
			i++
			b.WriteByte(c)
		case exec && c == '$':
			if last, ok := expand(i); ok {
				i = last
				continue
			}
			mark()
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
		in = in || quote != 0 || (c != ' ' && c != '\t')
	}
	end()
	return cmds
}

func envValue(s string) string {
	var b strings.Builder
	keep := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
			continue
		case quote == '"' && c == '\\' && i+1 < len(s) && strings.IndexByte("\"\\`$", s[i+1]) >= 0:
			i++
			c = s[i]
		case quote == 0 && b.Len() == 0 && (c == ' ' || c == '\t'):
			continue
		case quote == 0 && b.Len() == 0 && (c == '"' || c == '\''):
			quote = c
			continue
		case quote == 0 && c == '\\' && i+1 < len(s):
			i++
			c = s[i]
		}
		b.WriteByte(c)
		if quote != 0 || (c != ' ' && c != '\t') {
			keep = b.Len()
		}
	}
	return b.String()[:keep]
}
