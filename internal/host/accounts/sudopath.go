package accounts

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/host/progtab"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

// A sudo command is only as safe as the files it runs: whoever can replace the program, a script it runs, the interpreter on a
// #! line, or a directory above any of them, runs what they like as the command's run-as user.

// maxInterpreters is how many #! hops are followed. Linux follows 4 (BINPRM_MAX_RECURSION) and refuses a longer chain.
const maxInterpreters = 4

// maxLoaded is how many entries 1 walk may meet, and the most that the root-reach scan reads of 1 directory. It is a
// variable only so that a test can reach it with a small directory.
var maxLoaded = 10000

// judge is 1 judgment of a command. A refusal from a #! line never quotes its words, which are the file's contents, and
// names the file instead.
type judge struct {
	dirs       []string
	shebangMax int
	from       string
	depth      int
}

// sudoPathProblem says why someone other than root can change what the sudo command runs, or why the check cannot tell
// ("" if no one can), when its PATH is dirs. A file is opened only after the walk of its path has passed and an lstat
// has shown a regular file, so no unjudged path is followed and no device is opened.
func sudoPathProblem(command string, dirs []string, shebangMax int) string {
	return judge{dirs: dirs, shebangMax: shebangMax}.command(strings.Fields(command))
}

// refuse is why the command is left out: word breaks rule. In a #! line the word is the file's contents, so only the
// rule is given.
func (j judge) refuse(word, rule string) string {
	if j.from != "" {
		return "a word " + rule
	}
	return fmt.Sprintf("%q %s", word, rule)
}

func (j judge) command(words []string) string {
	if len(words) == 0 {
		return "the command is empty"
	}
	program, why := j.find(words[0])
	if why != "" || program == "" {
		return why
	}
	if why := rootowned.Problem(program); why != "" {
		return why
	}
	if name, prog, ok := progtab.Lookup(program); ok {
		why = j.words(name, prog, words[1:])
	} else {
		why = j.data(program, words[1:])
	}
	if why != "" {
		return why
	}
	return j.startedProblem(program)
}

// find is the file that the program word w names: w itself when it is absolute, or the first executable regular file of
// that name in dirs, or "" when none has it. A word with "=" is an assignment to env, whose variable the check does not
// judge.
func (j judge) find(w string) (string, string) {
	switch {
	case strings.Contains(w, "="):
		return "", j.refuse(w, "is an assignment of the environment of a command, which the check does not judge")
	case strings.HasPrefix(w, "/"):
		return w, ""
	case strings.Contains(w, "/") || w == "." || w == "..":
		return "", j.refuse(w, "is a program by a relative path, found from the working directory")
	}
	for _, d := range j.dirs {
		p := path.Join(d, w)
		fi, err := os.Stat(p)
		switch {
		case err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0:
			return p, ""
		case err != nil && !absent(err):
			return "", fmt.Sprintf("%s cannot be examined: %v", p, err)
		}
	}
	return "", ""
}

func absent(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) }

// data judges the words of a program outside progtab, which the check reads as data. A word with a "/" must be an
// absolute path that passes loaded, and one whose "/" comes later is refused, since the check cannot tell where its
// path starts.
func (j judge) data(program string, words []string) string {
	for _, w := range words {
		if !strings.Contains(w, "/") {
			continue
		}
		if why := j.loaded(w); why != "" {
			return fmt.Sprintf("%s is outside the table of programs that run code, so its words are data: %s", program, why)
		}
	}
	return ""
}

// words judges the words after the program name, which progtab's entry prog reads. A program that takes code and whose
// words give it none, or only code after which it reads more, reads its code from the caller's input.
func (j judge) words(name string, prog progtab.Program, words []string) string {
	got, isolated, bad := prog.Read(words)
	if bad.Rule != "" {
		return j.refuse(bad.Word, fmt.Sprintf("%s, so %s cannot be judged", bad.Rule, name))
	}
	started, inline, named := false, false, false
	for _, w := range got {
		started = started || w.Kind == progtab.Starts && !w.Prompts
		inline = inline || w.Kind == progtab.Code
		named = named || w.Kind.Names() && !w.Prompts
		if why := j.word(name, prog, w); why != "" {
			return why
		}
	}
	for _, w := range got {
		if w.Kind == progtab.Script && !isolated {
			if why := j.beside(prog, w.Text); why != "" {
				return why
			}
		}
	}
	switch {
	case !isolated && prog.FromCWD == progtab.Always:
		return j.refuse(name, "loads code from its working directory when it starts")
	case !isolated && prog.FromCWD == progtab.Inline && inline:
		return j.refuse(name, "runs inline code that finds modules from its working directory")
	case !named && !started && prog.TakesCode():
		return j.refuse(name, "is given no script, inline code or command line after which it stops reading, so it reads the code it runs from the caller's input")
	}
	if !started && prog.Default != "" {
		return j.command([]string{prog.Default})
	}
	return ""
}

// commandLine is a shell command line that the check can read as words, with no shell syntax, so none expands. The sudo
// grammar keeps every other character out of a sudo command, so only a #! line can hold one.
var commandLine = regexp.MustCompile(`^[A-Za-z0-9 _./@%+,:-]*$`)

// word judges 1 value or operand of the program name's words. Inline code runs what it names from the drop-in's PATH,
// so only where it finds its modules is judged.
func (j judge) word(name string, prog progtab.Program, w progtab.Word) string {
	switch w.Kind {
	case progtab.Flag, progtab.Isolate, progtab.Glued, progtab.Value, progtab.Code:
		return ""
	case progtab.Unjudged:
		return j.refuse(w.Option+" "+w.Text, "is a value that may change what "+name+" runs, which the check does not judge")
	case progtab.Module:
		return j.refuse(w.Text, "is a module or a class by name, which "+name+" finds on a search path")
	case progtab.Path:
		return j.loaded(w.Text)
	case progtab.List:
		return j.list(name, w.Text)
	case progtab.Runs:
		if why := j.file(w.Text); why != "" {
			return why
		}
		return j.startedProblem(w.Text)
	case progtab.Script:
		return j.script(name, prog, w.Text)
	case progtab.Command:
		if !commandLine.MatchString(w.Text) {
			return j.refuse(w.Text, "is a shell command line with shell syntax, which the check does not read")
		}
		return j.command(strings.Fields(w.Text))
	case progtab.Starts:
		if prog.Feeds {
			return j.refuse(name, "starts a command that gets more words from its input, which the check cannot see")
		}
		return j.command(w.Rest)
	case progtab.Each:
		return j.each(w.Text)
	case progtab.Applet:
		if strings.Contains(w.Text, "/") {
			return j.refuse(w.Text, "is not the bare name of a program that "+name+" holds")
		}
		if applet, ap, ok := progtab.Lookup(w.Text); ok {
			return j.words(applet, ap, w.Rest[1:])
		}
		return j.data(name+" "+w.Text, w.Rest[1:])
	case progtab.Name:
		if strings.Contains(w.Text, "/") {
			return j.file(w.Text)
		}
		return ""
	}
	return j.refuse(w.Text, "has a kind that the check does not know")
}

// file judges a path that a program runs, loads or acts on, which must be absolute.
func (j judge) file(p string) string {
	if !strings.HasPrefix(p, "/") {
		return j.refuse(p, "is a file by a relative path, found from the working directory")
	}
	return rootowned.Problem(p)
}

// script judges the script that the interpreter name runs: a regular file, or nothing yet, since a directory or a device
// holds code that its path does not show. An interpreter that runs another file for a word that names none
// (prog.Extensions) is refused a script that is not there.
func (j judge) script(name string, prog progtab.Program, p string) string {
	if why := j.file(p); why != "" {
		return why
	}
	fi, err := os.Stat(p)
	switch {
	case absent(err) && prog.Extensions:
		return j.refuse(p, "is not a file, and "+name+" would run another file that begins with it: name the file "+name+" runs")
	case absent(err):
		return ""
	case err != nil:
		return fmt.Sprintf("%s cannot be examined: %v", p, err)
	case !fi.Mode().IsRegular():
		return j.refuse(p, "is a script that is not a regular file, whose code "+name+" finds inside it")
	case prog.Shebang:
		return j.startedProblem(p)
	}
	return ""
}

// beside judges the modules that the interpreter prog finds beside script: each directory that progtab says, through
// loaded, and each file that it reads. The directories of 1 script share 1 walk, so that they share 1 budget and no
// directory is walked twice.
func (j judge) beside(prog progtab.Program, script string) string {
	if prog.Beside == progtab.Alone {
		return ""
	}
	real, err := filepath.EvalSymlinks(script)
	if absent(err) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("%s cannot be examined to find the modules beside it: %v", script, err)
	}
	w := newWalk()
	w.prog = &prog
	return j.besideIn(prog, script, real, w)
}

func (j judge) besideIn(prog progtab.Program, script, real string, w *walk) string {
	dirs, files := prog.BesideScript(script, real)
	for _, d := range dirs {
		if why := j.loadedIn(d, w); why != "" {
			return why
		}
	}
	for _, f := range files {
		if why := rootowned.Problem(f); why != "" {
			return why
		}
	}
	return ""
}

// linked judges what the interpreter finds beside p when p is a link, since node and php start the lookups of a linked
// module at its target. Only a walk of an interpreter with FromTarget calls it, because judging link targets for python
// walks directories that it never reads.
func (j judge) linked(prog progtab.Program, p string, w *walk) string {
	fi, err := os.Lstat(p)
	switch {
	case absent(err):
		return ""
	case err != nil:
		return fmt.Sprintf("%s cannot be examined: %v", p, err)
	case fi.Mode()&os.ModeSymlink == 0:
		return ""
	}
	real, err := filepath.EvalSymlinks(p)
	if absent(err) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("%s cannot be examined to find the modules beside its target: %v", p, err)
	}
	if fi, err := os.Stat(real); err == nil && fi.IsDir() {
		real = path.Join(real, "_")
	}
	return j.besideIn(prog, p, real, w)
}

// list judges a search list (progtab.List) of the program name, each element a path that the program loads code from.
// An empty element, ".", a relative element, and one with a blank, a "*" or a "$" are refused, since they name the
// working directory or are split or expanded further.
func (j judge) list(name, list string) string {
	for _, e := range progtab.Elements(list) {
		if !strings.HasPrefix(e, "/") || strings.ContainsAny(e, " \t*$") {
			return j.refuse(list, "is a search list of "+name+" with an element that is empty, relative or not 1 path")
		}
		if why := j.loaded(e); why != "" {
			return why
		}
	}
	return ""
}

// loaded judges a file or a directory that a program loads code from, and for a directory every entry below it, links
// to directories too. A walk meets a directory once, and stops at maxLoaded entries, which bounds a loop of links.
func (j judge) loaded(p string) string { return j.loadedIn(p, newWalk()) }

// walk is the state of the directories that 1 judgment walks: the entries left of its budget, and the directories it
// has met, by device and inode, since a link can lead to a directory again by another name.
type walk struct {
	budget int
	met    map[[2]uint64]bool
	prog   *progtab.Program
}

func newWalk() *walk { return &walk{budget: maxLoaded, met: map[[2]uint64]bool{}} }

func (w *walk) fromTarget() bool { return w.prog != nil && w.prog.FromTarget }

// first is whether fi is a directory that the walk has not met, and marks it met. A file system that gives no device and
// inode leaves every directory unmet, which the budget still bounds.
func (w *walk) first(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	id := [2]uint64{st.Dev, st.Ino}
	seen := w.met[id]
	w.met[id] = true
	return !seen
}

// loadedIn: a directory that w has met is skipped only after rootowned.Problem has judged the path that led to it, so a
// link is judged whether or not its target is walked again.
func (j judge) loadedIn(p string, w *walk) string {
	if why := j.file(p); why != "" {
		return why
	}
	return j.tree(p, p, w)
}

func (j judge) tree(top, dir string, w *walk) string {
	fi, why := directory(dir)
	switch {
	case fi == nil:
		return why
	case !w.first(fi):
		return ""
	}
	// The top directory can be a link itself and no entry of a walked directory leads to it, so it is judged here once
	// the walk holds it, which bounds the call.
	if dir == top && w.fromTarget() {
		if why := j.linked(*w.prog, dir, w); why != "" {
			return why
		}
	}
	paths, why := listing(dir)
	if why != "" {
		return why
	}
	for _, p := range paths {
		if w.budget--; w.budget < 0 {
			return fmt.Sprintf("%s holds more than %d entries that a program loads code from, which the check does not walk", top, maxLoaded)
		}
		if why := rootowned.Problem(p); why != "" {
			return why
		}
		if w.fromTarget() {
			if why := j.linked(*w.prog, p, w); why != "" {
				return why
			}
		}
		if why := j.tree(top, p, w); why != "" {
			return why
		}
	}
	return ""
}

func directory(dir string) (os.FileInfo, string) {
	fi, err := os.Stat(dir)
	switch {
	case absent(err), err == nil && !fi.IsDir():
		return nil, ""
	case err != nil:
		return nil, fmt.Sprintf("%s cannot be examined: %v", dir, err)
	}
	return fi, ""
}

func entries(dir string) ([]string, string) {
	if fi, why := directory(dir); fi == nil {
		return nil, why
	}
	return listing(dir)
}

func listing(dir string) ([]string, string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Sprintf("%s cannot be read for the files it holds: %v", dir, err)
	}
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = path.Join(dir, e.Name())
	}
	return out, ""
}

// each judges a directory whose every file a program starts (run-parts), and each of those files. A directory that is
// not there runs nothing.
func (j judge) each(dir string) string {
	if why := j.file(dir); why != "" {
		return why
	}
	return eachEntry(dir, j.startedProblem)
}

// searched judges a directory that a program is found in by name: the directory and each entry directly in it, a link
// at the file that it resolves to. A lookup opens only dir/name, so nothing below an entry is walked, which also keeps
// a link back to the directory from looping.
func searched(dir string) string {
	if why := rootowned.Problem(dir); why != "" {
		return why
	}
	return eachEntry(dir, func(string) string { return "" })
}

func eachEntry(dir string, also func(string) string) string {
	paths, why := entries(dir)
	if why != "" {
		return why
	}
	for _, p := range paths {
		if why := rootowned.Problem(p); why != "" {
			return why
		}
		if why := also(p); why != "" {
			return why
		}
	}
	return ""
}

// startedProblem judges the #! line of p as a command of its own: its interpreter and the interpreter's words, with p as
// their last. Linux and FreeBSD pass the rest of the line after the interpreter as 1 argument, so it is 1 word here.
func (j judge) startedProblem(p string) string {
	if p == j.from {
		return ""
	}
	interpreter, arg, why := j.shebang(p)
	if why != "" || interpreter == "" {
		return why
	}
	if j.depth >= maxInterpreters {
		return fmt.Sprintf("%s: more than %d #! interpreters in a chain", p, maxInterpreters)
	}
	words := []string{interpreter}
	if arg != "" {
		words = append(words, arg)
	}
	inner := judge{dirs: j.dirs, shebangMax: j.shebangMax, from: p, depth: j.depth + 1}
	if why := inner.command(append(words, p)); why != "" {
		return fmt.Sprintf("the #! line of %s: %s", p, why)
	}
	return ""
}

// shebang is the interpreter on p's #! line and the 1 argument after it, or "" for a file that has none, is not a
// regular file once its links are followed, or is not there. A file that cannot be read, or a line that the kernel
// would cut short (shebangMax), is a refusal.
func (j judge) shebang(p string) (interpreter, arg, why string) {
	real, err := filepath.EvalSymlinks(p)
	if absent(err) {
		return "", "", ""
	}
	if err != nil {
		return "", "", fmt.Sprintf("%s cannot be examined to find its interpreter: %v", p, err)
	}
	fi, err := os.Lstat(real)
	if err != nil {
		return "", "", fmt.Sprintf("%s cannot be examined to find its interpreter: %v", p, err)
	}
	if !fi.Mode().IsRegular() {
		return "", "", ""
	}
	f, err := regfile.OpenNoFollow(regfile.FS("/"), strings.TrimPrefix(real, "/"))
	var head []byte
	if err == nil {
		head, err = regfile.Read(f, real, int64(j.shebangMax))
	}
	switch {
	case errors.Is(err, regfile.ErrNotRegular):
		return "", "", ""
	case err != nil:
		return "", "", fmt.Sprintf("%s cannot be read to find its interpreter: %v", p, err)
	}
	line, isScript := bytes.CutPrefix(head, []byte("#!"))
	if !isScript {
		return "", "", ""
	}
	line, _, ended := bytes.Cut(line, []byte("\n"))
	if !ended && len(head) == j.shebangMax {
		return "", "", fmt.Sprintf("%s has a #! line longer than the %d bytes the kernel reads", p, j.shebangMax)
	}
	interpreter = strings.Trim(string(line), " \t")
	if i := strings.IndexAny(interpreter, " \t"); i >= 0 {
		interpreter, arg = interpreter[:i], strings.TrimLeft(interpreter[i:], " \t")
	}
	switch {
	case interpreter == "":
		return "", "", fmt.Sprintf("%s starts with #! but names no interpreter", p)
	case !strings.HasPrefix(interpreter, "/"):
		return "", "", fmt.Sprintf("%s names its #! interpreter by a relative path", p)
	}
	return interpreter, arg, ""
}
