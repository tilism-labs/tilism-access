package rootreach

import (
	"path"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/progtab"
)

// shellWords are the shell's words that name another command that root runs, beside progtab's table, and both are read
// with Program.Skim. find is here and not in the table because it runs a command only through -exec, which no sudo
// command can hold.
var shellWords = map[string]progtab.Program{
	"find": {Syntax: progtab.Words, Operands: []progtab.Kind{progtab.Name}, Permutes: true, Options: map[string]progtab.Kind{
		"-exec": progtab.Starts, "-execdir": progtab.Starts, "-ok": progtab.Starts, "-okdir": progtab.Starts,
	}},
	"exec":    {Syntax: progtab.Getopt, Operands: []progtab.Kind{progtab.Starts}, Options: map[string]progtab.Kind{"-a": progtab.Value}},
	"command": {Syntax: progtab.Getopt, Operands: []progtab.Kind{progtab.Starts}},
	".":       sourced, "source": sourced,
}

var sourced = progtab.Program{Syntax: progtab.Getopt, Operands: []progtab.Kind{progtab.Script, progtab.Value}}

var assigners = []string{"export", "readonly", "declare", "typeset", "local"}

func wrapperOf(w sword) (string, progtab.Program, bool) {
	if w.cut >= 0 {
		return "", progtab.Program{}, false
	}
	if p, ok := shellWords[path.Base(w.text)]; ok {
		return path.Base(w.text), p, true
	}
	return progtab.Lookup(w.text)
}

// wrapped reads the words after the command word of the wrapper name: its values and operands by kind, and then the
// command that it runs. What the wrapper changes for its command (chroot's root, env's PATH, the cd of a sh -c line)
// ends with it.
func (c *cmdLine) wrapped(name string, prog progtab.Program, words []sword) {
	defer c.restore(c.scope)
	var wd *sword
	rooted := false
	for _, w := range prog.Skim(texts(words)) {
		v := valueOf(words[w.At], w.Text)
		switch w.Kind {
		case progtab.Path, progtab.Runs, progtab.Script:
			if name == "." || name == "source" {
				c.onPath(v)
			}
			c.judge(v, ruleRun)
		case progtab.List:
			for _, e := range v.fields(":") {
				c.libPath(e)
			}
		case progtab.Command:
			c.script(w.Text)
		case progtab.Each:
			c.judge(v, ruleDir)
		case progtab.Name:
			c.judge(v, ruleArg)
		case progtab.Value:
			if w.Option == "" && !slices.Contains(prog.Operands, progtab.Starts) {
				c.judge(v, ruleArg)
			}
		case progtab.Unjudged:
			switch {
			case name == "chroot" && w.Option == "", name == "unshare" && (w.Option == "-R" || w.Option == "--root"):
				c.judge(v, ruleRun)
				c.chroot(v)
				rooted = true
			case name == "unshare" && (w.Option == "-w" || w.Option == "--wd"):
				wd = &v
			}
		case progtab.Starts, progtab.Applet:
			switch {
			case wd == nil:
			case rooted && !path.IsAbs(wd.text): // unshare changes to it from where it started, outside its root
				c.unresolved()
			default:
				c.cd(*wd)
			}
			rest := words[w.At:]
			for name == "env" && len(rest) > 0 && c.assign(rest[0]) {
				rest = rest[1:]
			}
			c.command(rest)
		case progtab.Flag, progtab.Isolate, progtab.Glued, progtab.Code, progtab.Module:
		}
	}
}

func valueOf(w sword, text string) sword {
	off := len(w.text) - len(text)
	if off == 0 {
		return w
	}
	v := literal(text)
	if w.cut >= 0 {
		v.cut, v.inst = max(w.cut-off, 0), w.inst
	}
	return v
}
