package rootreach

import (
	"cmp"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/progtab"
)

// sword is a word of a command line or a unit setting with its quotes removed. cut is the index of its first character
// that an expansion leaves unknown, or -1 when every character is literal, and inst is whether that expansion is an
// instance specifier of a template that runs as no instance.
type sword struct {
	text string
	cut  int
	inst bool
}

func literal(s string) sword { return sword{text: s, cut: -1} }

// instanceOnly is whether w names nothing but what a template's instance would, so no literal part of it is left to
// judge.
func (w sword) instanceOnly() bool { return w.cut == 0 && w.inst }

// fields splits w at each of the bytes of seps. A part after the first expansion is unknown and left out, and a word
// that starts with an expansion is kept whole.
func (w sword) fields(seps string) []sword {
	if w.cut == 0 {
		return []sword{w}
	}
	lit := w.text
	if w.cut > 0 {
		lit = w.text[:w.cut]
	}
	parts := strings.FieldsFunc(lit, func(r rune) bool { return strings.ContainsRune(seps, r) })
	out := make([]sword, len(parts))
	for i, part := range parts {
		out[i] = literal(part)
	}
	if n := len(out); w.cut > 0 && n > 0 && !strings.ContainsRune(seps, rune(lit[len(lit)-1])) {
		out[n-1].cut = len(parts[n-1])
	}
	return out
}

type rule int

const (
	// ruleRun is the full rule, for what root runs or loads: whoever can change the path, or a directory above it, is root.
	ruleRun rule = iota
	// ruleArg is for a word that root reads or acts on, which counts only when it is a regular file. Judging every word as
	// a program would make /tmp, which is sticky and world-writable, put every account into root on any host that cleans
	// it from cron.
	ruleArg
	// ruleDir is for a directory that root runs or reads every file of: the directory and each entry directly in it that
	// is not a directory get the full rule. What is below a sub-directory is not judged, since nothing loads it by being
	// there.
	ruleDir
	// ruleLib is for a directory that a loader finds code in, with its sub-directories: the directory and every entry
	// below it get the full rule, up to maxEntries in all, past which the tree is a gap.
	ruleLib
)

// target is a path that a command line names, how it is judged, and the account that runs it, "" for root.
type target struct {
	path string
	rule rule
	as   string
	tree string
}

// codeVars are the environment variables whose value names what a program loads as code, with the rule for each path in
// it; a root process that has 1 of them set runs what those files say. PATH is read apart, by lookIn, and so are the
// switch variables, by switchVars.
var codeVars = map[string]rule{
	"LD_PRELOAD": ruleRun, "LD_AUDIT": ruleRun, "BASH_ENV": ruleRun, "PYTHONHOME": ruleRun, "PYTHONSTARTUP": ruleRun,
	"JAVA_TOOL_OPTIONS": ruleRun, "_JAVA_OPTIONS": ruleRun, "JDK_JAVA_OPTIONS": ruleRun, "NODE_OPTIONS": ruleRun,
	"LD_LIBRARY_PATH": ruleLib, "GCONV_PATH": ruleLib, "PYTHONPATH": ruleLib, "PYTHONUSERBASE": ruleLib,
	"PERL5LIB": ruleLib, "PERLLIB": ruleLib, "RUBYLIB": ruleLib, "NODE_PATH": ruleLib, "CLASSPATH": ruleLib,
}

// switchVars are the environment variables whose value is switches of an interpreter, by the name of its entry in
// progtab's table, which reads their -I and -r as it reads them on a command line.
var switchVars = map[string]string{"PERL5OPT": "perl", "RUBYOPT": "ruby"}

// scope is where a command line finds what it names: the root that its paths are in, the directories a relative word
// may be found from, and the directories a command named without one is looked up in. A wrapped command, a subshell, a
// command substitution, and each Exec and cron line end with the scope they started in; a brace group and eval do not.
type scope struct {
	root       string
	dirs, path []string
}

type cmdLine struct {
	scope
	home          string
	as            string // the account that the line runs as, "" for root
	targets       []target
	line, unknown string
	maybe         bool
	depth         int
}

func (c *cmdLine) restore(s scope) { c.scope = s }

// grammar are the reserved words of sh that can start a segment before its command, and the words that end a construct.
// They are not wrappers, so a cd, an export or an assignment after one of these holds as sh holds it.
var grammar = []string{"{", "!", "if", "then", "else", "elif", "do", "while", "until", "}", "fi", "done", "esac"}

// opens are the words that start a construct whose segments may not run when the segments after it do, a brace group
// among them, since one after || runs on a condition too; closes are the words that end them.
var opens, closes = []string{"{", "if", "while", "until", "for", "case", "select"}, []string{"}", "fi", "done", "esac"}

// script reads a shell command line a segment at a time, with each redirection's target as an argument. A line that the
// segment being read may not run (x || eval ...) is read as inside a construct of opens.
func (c *cmdLine) script(text string) {
	defer func(depth int, maybe bool) { c.depth, c.maybe = depth, maybe }(c.depth, c.maybe)
	if c.maybe {
		c.depth++
	}
	outer := make([]scope, 0, 1)
	for _, s := range shellSegments(text, c.home) {
		switch s.kind {
		case segStart:
			outer = append(outer, c.scope)
		case segEnd:
			if n := len(outer); n > 0 {
				c.scope, outer = outer[n-1], outer[:n-1]
			}
		}
		for len(s.words) > 0 && s.words[0].cut < 0 {
			t := s.words[0].text
			if slices.Contains(opens, t) {
				c.depth++
			} else if slices.Contains(closes, t) {
				c.depth = max(c.depth-1, 0)
			}
			if !slices.Contains(grammar, t) {
				break
			}
			s.words = s.words[1:]
		}
		c.maybe = s.joined || c.depth > 0
		for len(s.words) > 0 && c.assign(s.words[0]) {
			s.words = s.words[1:]
		}
		c.command(s.words)
		for _, w := range s.redirects {
			c.judge(w, ruleArg)
		}
	}
}

func (c *cmdLine) command(words []sword) {
	if len(words) == 0 {
		return
	}
	w, rest := words[0], words[1:]
	switch {
	case w.text == "[", w.text == "[[", w.text == "test":
		return
	case w.text == "cd", w.text == "pushd":
		if i := slices.IndexFunc(rest, func(a sword) bool { return !strings.HasPrefix(a.text, "-") }); i >= 0 {
			c.cd(rest[i])
		}
		return
	case w.text == "eval":
		c.script(strings.Join(texts(rest), " "))
		return
	case slices.Contains(assigners, w.text):
		for _, a := range rest {
			c.assign(a)
		}
		return
	}
	c.program(w)
	if name, prog, ok := wrapperOf(w); ok {
		c.wrapped(name, prog, rest)
		return
	}
	c.args(rest)
}

func (c *cmdLine) args(words []sword) {
	for _, w := range words {
		c.judge(w, ruleArg)
	}
}

func texts(words []sword) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w.text
	}
	return out
}

// cd makes w a directory that the later relative words are found from: a cd that runs whenever they do replaces those
// directories, and one that may not run adds to them. A cd that runs is taken to succeed, since an account that can make
// it fail controls the parent of its directory, which is judged.
func (c *cmdLine) cd(w sword) {
	c.judge(w, ruleRun)
	if w.cut >= 0 {
		return
	}
	var dirs []string
	if c.maybe {
		dirs = slices.Clone(c.dirs)
	}
	for _, d := range c.local(w.text) {
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	c.dirs = dirs
}

// chroot makes w the root that the rest of the command's paths are in. A root with an expansion, or a relative one
// after a cd that may not have run, is not known, so neither is what runs in it.
func (c *cmdLine) chroot(w sword) {
	roots := c.local(w.text)
	if w.cut >= 0 || len(roots) != 1 {
		c.unresolved()
		return
	}
	c.root, c.dirs = c.root+strings.TrimSuffix(roots[0], "/"), []string{"/"}
}

func (c *cmdLine) assign(w sword) bool {
	name, v, ok := assignment(w)
	if !ok {
		return false
	}
	if name == "PATH" {
		c.lookIn(v)
	} else if r, loads := codeVars[name]; loads {
		for _, p := range v.fields(": ") {
			if r == ruleLib {
				c.libPath(p)
			} else {
				c.judge(p, r)
			}
		}
	} else if interp, switches := switchVars[name]; switches {
		_, prog, _ := progtab.Lookup(interp)
		c.wrapped(interp, prog, dashed(prog, v.fields(" \t")))
	}
	return true
}

// libPath judges p, an element of a loader's path list, by ruleLib, except that an element dir/* or * is judged as dir
// by ruleDir, as Java reads it, for every ruleLib variable. To any other loader that element names a directory called *,
// which only root or whoever can change dir can make, so the narrowing is deliberate.
func (c *cmdLine) libPath(p sword) {
	dir, wild := strings.CutSuffix(p.text, "*")
	if !wild || (dir != "" && !strings.HasSuffix(dir, "/")) || (p.cut >= 0 && p.cut != len(dir)) {
		c.judge(p, ruleLib)
		return
	}
	if dir != "/" {
		dir = strings.TrimSuffix(dir, "/")
	}
	c.judge(literal(cmp.Or(dir, ".")), ruleDir)
}

func assignment(w sword) (name string, value sword, ok bool) {
	name, text, ok := strings.Cut(w.text, "=")
	if !ok || !validName(name) || (w.cut >= 0 && w.cut <= len(name)) {
		return "", sword{}, false
	}
	value = literal(text)
	if w.cut >= 0 {
		value.cut, value.inst = w.cut-len(name)-1, w.inst
	}
	return name, value, true
}

// dashed is the words of a switch variable as its interpreter, whose entry is prog, reads them. It gives a - to the
// word that prog reads as the first operand, again until none is left, which for perl can only judge more.
func dashed(prog progtab.Program, words []sword) []sword {
	for {
		got := prog.Skim(texts(words))
		i := slices.IndexFunc(got, func(w progtab.Word) bool { return w.Option == "" })
		if i < 0 || strings.HasPrefix(words[got[i].At].text, "-") {
			return words
		}
		w := &words[got[i].At]
		w.text = "-" + w.text
		if w.cut >= 0 {
			w.cut++
		}
	}
}

// lookIn adds the directories of the PATH value v, each with the full rule, to those that a command named without a
// directory is looked up in. It never takes one away, so that whichever directories the setting's scope gives a lookup,
// every one is judged.
func (c *cmdLine) lookIn(v sword) {
	dirs := slices.Clone(c.path)
	start := 0
	for _, e := range strings.Split(v.text, ":") {
		dir := literal(cmp.Or(e, "."))
		if v.cut >= 0 && start+len(e) > v.cut {
			from := max(v.cut-start, 0)
			if i := strings.IndexAny(e[from:], "$`\x00"); i >= 0 {
				dir.cut, dir.inst = from+i, v.inst && start+from+i == v.cut
			}
		}
		start += len(e) + 1
		if e == "$PATH" || e == "${PATH}" {
			continue
		}
		c.judge(dir, ruleRun)
		if dir.cut < 0 {
			dirs = append(dirs, c.local(dir.text)...)
		}
	}
	c.path = dirs
}

func validName(s string) bool {
	return s != "" && strings.Trim(s, "_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" && (s[0] < '0' || s[0] > '9')
}

func (c *cmdLine) program(w sword) {
	if !c.onPath(w) {
		c.judge(w, ruleRun)
	}
}

// onPath adds, for a literal w with no directory, the file of that name in each directory of the line's PATH, with the
// full rule, and is whether w is one. A directory that the account can add it to may come first, so every one is
// judged.
func (c *cmdLine) onPath(w sword) bool {
	if w.cut >= 0 || w.text == "" || strings.Contains(w.text, "/") {
		return false
	}
	for _, dir := range c.path {
		c.add(dir+"/"+w.text, ruleRun)
	}
	return true
}

// judge adds what w names, by rule r. Where a word with an expansion names what root runs, a leading expansion makes
// the line unknown, and a later one gets the full rule on its longest literal directory.
func (c *cmdLine) judge(w sword, r rule) {
	switch {
	case w.text == "", strings.HasPrefix(w.text, "-"),
		w.text == os.DevNull, strings.HasPrefix(w.text, "/dev/std"), strings.HasPrefix(w.text, "/dev/fd/"):
	case w.cut >= 0 && r == ruleArg, w.instanceOnly():
	case w.cut == 0:
		c.unresolved()
	case w.cut > 0:
		if i := strings.LastIndexByte(w.text[:w.cut], '/'); i >= 0 {
			c.add(w.text[:max(i, 1)], ruleRun)
		}
	default:
		c.add(w.text, r)
	}
}

func (c *cmdLine) unresolved() {
	if c.unknown == "" {
		c.unknown = c.line
	}
}

// add records p, from each of the line's directories when it is relative, inside the line's root. It is not cleaned: the
// walk resolves ".." as the kernel does, from the physical directory reached.
func (c *cmdLine) add(p string, r rule) {
	for _, l := range c.local(p) {
		c.targets = append(c.targets, target{path: l, rule: r, as: c.as, tree: c.root})
	}
}

func (c *cmdLine) local(p string) []string {
	if path.IsAbs(p) {
		return []string{p}
	}
	out := make([]string, len(c.dirs))
	for i, d := range c.dirs {
		out[i] = strings.TrimSuffix(d, "/") + "/" + p
	}
	return out
}
