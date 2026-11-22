package rootreach

import (
	"cmp"
	"path"
	"strings"
)

type tabKind int

const (
	systemTab tabKind = iota
	spoolTab
	anacronTab
)

func (h *hostState) crontab(p string, kind tabKind) {
	h.add(p, target{path: p, rule: ruleRun})
	files := []string{p}
	if entries, isDir := h.list(p); isDir {
		files = nil
		for _, ent := range entries {
			if f := path.Join(p, ent.Name()); !ent.IsDir() {
				h.add(p, target{path: f, rule: ruleRun})
				files = append(files, f)
			}
		}
	}
	for _, f := range files {
		text, _ := h.text(f)
		h.cronLines(f, text, kind, "")
	}
}

// spool adds root's crontab p and every crontab of the spool directory that holds it. cron runs each as the account it
// is named for, so what its lines run is an edge to root when that account reaches root.
func (h *hostState) spool(p string) {
	h.add(p, target{path: p, rule: ruleRun})
	dir := path.Dir(p)
	entries, _ := h.list(dir)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		f, as := path.Join(dir, ent.Name()), ent.Name()
		if isRoot(as, h.facts.UID0) {
			as = ""
		}
		h.add(f, target{path: f, rule: ruleRun, as: as})
		text, _ := h.text(f)
		h.cronLines(f, text, spoolTab, as)
	}
}

// cronLines adds what a crontab's lines run and the settings that change what runs it; owner is the account whose spool
// crontab it is, "" for root. Every line starts as the owner's, since a line's user holds for that line alone.
func (h *hostState) cronLines(f, text string, kind tabKind, owner string) {
	c := cmdLine{scope: scope{dirs: []string{h.homeOf(cmp.Or(owner, "root"))}, path: h.cmdPath}}
	for _, l := range lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		c.line, c.as = l, owner
		if name, value, isEnv := strings.Cut(l, "="); isEnv && validName(strings.TrimSpace(name)) {
			c.env(strings.TrimSpace(name), strings.Trim(strings.TrimSpace(value), `"'`))
			continue
		}
		skip := 5
		switch {
		case kind == anacronTab:
			skip = 3
		case l[0] == '@':
			skip = 1
		}
		user := cmp.Or(owner, "root")
		if kind == systemTab {
			skip++
		}
		fields, command := cutFields(l, skip)
		if len(fields) < skip || command == "" {
			continue
		}
		if kind == systemTab {
			if user = fields[skip-1]; !isRoot(user, h.facts.UID0) {
				c.as = user
			}
		}
		tab := c.dirs
		c.home = h.homeOf(user)
		c.dirs = []string{c.home}
		c.script(cronCommand(command))
		c.dirs = tab
	}
	h.addLine(f, &c)
}

func (c *cmdLine) env(name, value string) {
	if name == "SHELL" {
		c.judge(literal(value), ruleRun)
		return
	}
	c.assign(literal(name + "=" + value))
}

func cutFields(l string, n int) (fields []string, rest string) {
	rest = l
	for range n {
		rest = strings.TrimLeft(rest, " \t")
		end := strings.IndexAny(rest, " \t")
		if end < 0 {
			end = len(rest)
		}
		if end == 0 {
			break
		}
		fields, rest = append(fields, rest[:end]), rest[end:]
	}
	return fields, strings.TrimLeft(rest, " \t")
}

// cronCommand is a crontab command as cron hands it to the shell: each % that no backslash escapes is a newline, and
// what follows the first is the command's input, which is read as commands too, since a shell may run it.
func cronCommand(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && s[i+1] == '%':
			b.WriteByte('%')
			i++
		case s[i] == '%':
			b.WriteByte('\n')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
