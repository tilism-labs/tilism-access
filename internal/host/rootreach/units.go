package rootreach

import (
	"cmp"
	"iter"
	"maps"
	"path"
	"slices"
	"strings"
)

var unitTypes = []string{"service", "socket", "mount", "swap", "timer", "path"}

var unitSections = []string{"[Service]", "[Socket]", "[Mount]", "[Swap]"}

// rootCaps are the capabilities that make a process root in all but its uid. A unit whose AmbientCapabilities= gives its
// user 1 of them runs as root does.
var rootCaps = []string{"CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_SETUID", "CAP_SETGID", "CAP_CHOWN",
	"CAP_FOWNER", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SYS_RAWIO"}

const execPrefixes = "@-:+!|"

type pathKind int

const (
	onePath pathKind = iota
	searchPath
	bindPaths
)

// unitPaths are the settings of a unit whose value is a path that root runs from, loads, mounts or reads its
// environment from, so each path gets the full rule: whoever can change one is root once the unit runs.
var unitPaths = map[string]pathKind{
	"EnvironmentFile": onePath, "WorkingDirectory": onePath, "RootDirectory": onePath, "RootImage": onePath,
	"What": onePath, "ExecSearchPath": searchPath, "BindPaths": bindPaths, "BindReadOnlyPaths": bindPaths,
}

func unitType(name string) string {
	t := strings.TrimPrefix(path.Ext(name), ".")
	if len(name) > len(t)+1 && slices.Contains(unitTypes, t) {
		return t
	}
	return ""
}

func instance(name string) (inst string, ok bool) {
	_, inst, ok = strings.Cut(strings.TrimSuffix(name, path.Ext(name)), "@")
	return inst, ok
}

// units adds each unit directory, unit and drop-in, and what each merged unit has root run or read. A template that no
// link names an instance of runs with %i unresolved, and a drop-in directory that no unit here takes is read as a unit
// of its own.
func (h *hostState) units(unitDirs, dropInDirs []string) {
	for _, dir := range unitDirs {
		h.add(dir, target{path: dir, rule: ruleRun})
	}
	dropIns := h.dropIns(dropInDirs)
	taken := map[string]bool{}
	// merged is the text of the drop-ins that systemd applies to a unit, once for each way systemd may rank a same-named
	// drop-in of a type's and a unit's directory. Either guess can fail open, so each outcome is judged and a path that
	// root reaches under either counts.
	merged := func(name string) []string {
		names := dropInNames(name)
		for _, d := range names {
			taken[d] = true
		}
		text := func(order iter.Seq2[int, string]) string {
			var confs []conf
			seen := map[string]bool{}
			for _, d := range order {
				for _, c := range dropIns[d] {
					if !seen[c.name] {
						seen[c.name] = true
						confs = append(confs, c)
					}
				}
			}
			slices.SortFunc(confs, func(a, b conf) int { return strings.Compare(a.name, b.name) })
			var b strings.Builder
			for _, c := range confs {
				b.WriteString(c.text)
			}
			return b.String()
		}
		specific, general := text(slices.Backward(names)), text(slices.All(names))
		if specific == general {
			return []string{specific}
		}
		return []string{specific, general}
	}
	judge := func(name, base string) {
		for _, dropIn := range merged(name) {
			h.unit(name, base+"\n"+dropIn)
		}
	}
	type file struct{ name, text string }
	var found []file
	files := map[string]string{}
	enabled := map[string]bool{}
	for _, dir := range unitDirs {
		entries, _ := h.list(dir)
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() {
				h.enables(path.Join(dir, name), enabled)
				continue
			}
			if unitType(name) == "" {
				continue
			}
			p := path.Join(dir, name)
			text, masked := h.text(p)
			if masked { // replacing the link needs the directory, which is added above, and /dev/null runs nothing
				continue
			}
			h.add(name, target{path: p, rule: ruleRun})
			found = append(found, file{name, text})
			if _, ok := files[name]; !ok {
				files[name] = text
			}
		}
	}
	instanced := map[string]bool{}
	for name := range enabled {
		instanced[template(name)] = true
	}
	for _, f := range found {
		if !instanced[f.name] {
			judge(f.name, f.text)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(enabled)) {
		if _, own := files[name]; !own {
			judge(name, files[template(name)])
		}
	}
	for _, d := range slices.Sorted(maps.Keys(dropIns)) {
		if name := strings.TrimSuffix(d, ".d"); !taken[d] && unitType(name) != "" {
			judge(name, files[template(name)])
		}
	}
}

func (h *hostState) enables(dir string, enabled map[string]bool) {
	if !strings.HasSuffix(dir, ".wants") && !strings.HasSuffix(dir, ".requires") {
		return
	}
	h.add(dir, target{path: dir, rule: ruleRun})
	entries, _ := h.list(dir)
	for _, ent := range entries {
		if inst, ok := instance(ent.Name()); ok && inst != "" && unitType(ent.Name()) != "" {
			enabled[ent.Name()] = true
		}
	}
}

type conf struct{ name, text string }

func (h *hostState) dropIns(dirs []string) map[string][]conf {
	out := map[string][]conf{}
	for _, dir := range dirs {
		entries, _ := h.list(dir)
		for _, ent := range entries {
			name := ent.Name()
			if unit, ok := strings.CutSuffix(name, ".d"); !ok || (unitType(unit) == "" && !slices.Contains(unitTypes, unit)) {
				continue
			}
			d := path.Join(dir, name)
			h.add(name, target{path: d, rule: ruleRun})
			confs, _ := h.list(d)
			for _, c := range confs {
				if f := path.Join(d, c.Name()); !c.IsDir() && strings.HasSuffix(f, ".conf") {
					h.add(name, target{path: f, rule: ruleRun})
					text, _ := h.text(f)
					out[name] = append(out[name], conf{c.Name(), text + "\n"})
				}
			}
		}
	}
	return out
}

func dropInNames(name string) []string {
	t := unitType(name)
	stem := strings.TrimSuffix(name, "."+t)
	prefix, _, instance := strings.Cut(stem, "@")
	out := []string{t + ".d"}
	for i := range len(prefix) {
		if prefix[i] == '-' {
			out = append(out, prefix[:i+1]+"."+t+".d")
		}
	}
	if instance {
		out = append(out, prefix+"@."+t+".d")
	}
	return slices.Compact(append(out, name+".d"))
}

func template(name string) string {
	t := unitType(name)
	if prefix, _, ok := strings.Cut(strings.TrimSuffix(name, "."+t), "@"); ok {
		return prefix + "@." + t
	}
	return name
}

type unit struct {
	// users, groups and ambient are the values of every User=, Group= and SupplementaryGroups=, and
	// AmbientCapabilities=, which runsAs judges whatever order systemd reads them in.
	users, groups, ambient []string
	// startOnly is PermissionsStartOnly=, under which every Exec line but ExecStart runs with full privileges. Any value
	// that is true counts, whatever order the drop-ins are read in.
	startOnly bool
	execs     [][2]string
	settings  [][2]string
}

func parseUnit(text string) unit {
	var u unit
	section := ""
	for _, l := range unitLines(text) {
		if strings.HasPrefix(l, "[") {
			section = l
			continue
		}
		key, value, found := strings.Cut(l, "=")
		if !found || !slices.Contains(unitSections, section) {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		_, isPath := unitPaths[key]
		switch {
		case key == "User":
			u.users = append(u.users, value)
		case key == "Group" || key == "SupplementaryGroups":
			u.groups = append(u.groups, value)
		case key == "AmbientCapabilities":
			u.ambient = append(u.ambient, value)
		case key == "PermissionsStartOnly":
			u.startOnly = u.startOnly || slices.Contains([]string{"1", "yes", "y", "true", "t", "on"}, strings.ToLower(value))
		case isPath || key == "Environment" || key == "UnsetEnvironment" || key == "PAMName":
			u.settings = append(u.settings, [2]string{key, value})
		case strings.HasPrefix(key, "Exec") && !strings.HasSuffix(key, "Paths"): // ExecPaths= is a sandbox setting
			u.execs = append(u.execs, [2]string{key, value})
		}
	}
	return u
}

func unitLines(text string) []string {
	var out []string
	var joined strings.Builder
	joining := false
	for _, l := range lines(text) {
		l = strings.TrimSpace(l)
		if joining && (strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";")) {
			continue
		}
		if s, ok := strings.CutSuffix(l, `\`); ok && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, ";") {
			joined.WriteString(s + " ")
			joining = true
			continue
		}
		joined.WriteString(l)
		out = append(out, joined.String())
		joined.Reset()
		joining = false
	}
	if joining {
		out = append(out, joined.String())
	}
	return out
}

// runsAs is the account that a unit's processes run as and whether the unit counts as root's. It does unless every
// User= names an account that is not root and at least 1 does, or when 1 of its groups reaches root or
// AmbientCapabilities= keeps 1 of rootCaps.
func (h *hostState) runsAs(u unit, spec func(byte) (string, bool)) (user string, root bool) {
	others := 0
	for _, v := range u.users {
		if words := unitWords(v, spec); len(words) > 0 && words[0].text != "" { // "" resets User=, as %i does outside a template
			user = words[0].text
			if words[0].cut < 0 && !isRoot(user, h.facts.UID0) {
				others++
			}
		}
	}
	if len(u.users) == 0 || others < len(u.users) {
		return "root", true
	}
	return user, slices.ContainsFunc(u.groups, func(v string) bool { return h.rootGroup(v, spec) }) || keepsRootCap(u.ambient)
}

// rootGroup is whether a Group= or SupplementaryGroups= value names a group that reaches root, by a name or a gid, or
// by a specifier that is not resolved, which could name 1.
func (h *hostState) rootGroup(value string, spec func(byte) (string, bool)) bool {
	return slices.ContainsFunc(unitWords(value, spec), func(w sword) bool {
		return w.cut >= 0 || groupReaches(h.facts, w.text, h.gidOf(w.text))
	})
}

// keepsRootCap is whether the AmbientCapabilities= values give 1 of rootCaps, a ~ list counting unless it names them
// all. An empty value, which resets the list, is ignored, so that the answer does not depend on the order that systemd
// merges drop-ins in.
func keepsRootCap(values []string) bool {
	for _, v := range values {
		list, inverted := strings.CutPrefix(v, "~")
		names := strings.Fields(strings.ToUpper(list))
		named := 0
		for _, c := range rootCaps {
			if slices.Contains(names, c) {
				named++
			}
		}
		if (!inverted && named > 0) || (inverted && named < len(rootCaps)) {
			return true
		}
	}
	return false
}

type execCommand struct {
	key, flags, line string
	words            []sword
}

func (u unit) commands(spec func(byte) (string, bool), env func(string) (string, bool)) []execCommand {
	var out []execCommand
	for _, e := range u.execs {
		for _, words := range execCommands(e[1], spec, env) {
			if len(words) == 0 {
				continue
			}
			flags, program := execHead(words)
			n := len(flags)
			cmd := execCommand{key: e[0], flags: flags, line: e[0] + "=" + e[1]}
			words[0] = sword{text: words[0].text[n:], cut: max(words[0].cut-n, -1), inst: words[0].inst}
			words = words[program:]
			if strings.Contains(cmd.flags, "@") && len(words) > 1 {
				words = append(words[:1:1], words[2:]...)
			}
			cmd.words = words
			out = append(out, cmd)
		}
	}
	return out
}

func execHead(words []sword) (flags string, program int) {
	text := strings.TrimLeft(words[0].text, execPrefixes)
	if flags = words[0].text[:len(words[0].text)-len(text)]; text == "" {
		return flags, 1
	}
	return flags, 0
}

// unit adds what a unit's merged text has run or read: its path settings, the code its environment loads, and the
// commands of every Exec line. A command is root's when runsAs says the unit is or the line is privileged, and the
// settings are root's when any command is.
func (h *hostState) unit(name, text string) {
	u := parseUnit(text)
	user, rootRun := h.runsAs(u, h.unitSpec(name, ""))
	spec := h.unitSpec(name, user)
	cmds := u.commands(spec, nil)
	privileged := func(e execCommand) bool {
		return rootRun || strings.ContainsAny(e.flags, "+!") || (u.startOnly && e.key != "ExecStart")
	}
	as := func(root bool) string {
		if root {
			return ""
		}
		return user
	}
	c := cmdLine{scope: scope{dirs: []string{"/"}, path: h.cmdPath}, home: h.homeOf(user), as: as(rootRun || slices.ContainsFunc(cmds, privileged))}
	tree := ""
	env := unitEnv{vars: map[string]sword{}, files: map[string]sword{}, unset: map[string]bool{}}
	for _, s := range u.settings {
		key, value := s[0], s[1]
		c.line = key + "=" + value
		if key == "WorkingDirectory" && strings.TrimPrefix(value, "-") == "~" {
			value = "%h"
		}
		if value == "" {
			switch key {
			case "RootDirectory":
				tree = ""
			case "WorkingDirectory":
				c.dirs = []string{"/"}
			case "Environment":
				clear(env.vars)
			case "EnvironmentFile":
				clear(env.files)
			}
		}
		for _, w := range unitWords(value, spec) {
			tree = cmp.Or(h.setting(&c, &env, key, w), tree)
		}
	}
	// The prefixes, which decide whose the settings are, were read before the settings, and the commands are read again
	// with the variables that the settings give them. No prefix depends on a variable, since systemd reads the prefixes
	// before it substitutes.
	cmds = u.commands(spec, env.lookup)
	// Each Exec command starts from the unit's scope. This backs up wrapped's restore, for a command that changes the
	// scope outside a wrapper.
	unitScope := c.scope
	for _, e := range cmds {
		c.scope, c.line, c.as = unitScope, e.line, as(privileged(e))
		if !strings.Contains(e.flags, "+") {
			c.root = tree
		}
		c.exec(e)
	}
	h.addLine(name, &c)
}

// setting reads 1 word of a unit setting into c and env, and is the tree that RootDirectory= names, "" for any other
// setting. A WorkingDirectory= or RootDirectory= that an expansion leaves unknown, or an EnvironmentFile= glob, makes
// the line unknown.
func (h *hostState) setting(c *cmdLine, env *unitEnv, key string, w sword) (tree string) {
	switch key {
	case "Environment":
		c.assign(w)
		env.assign(env.vars, w)
		return ""
	case "UnsetEnvironment":
		env.drop(w)
		return ""
	case "PAMName": // the PAM modules' variables override the unit's own, and systemd substitutes after them
		env.unknown = true
		return ""
	}
	if strings.HasPrefix(w.text, "-") {
		w.text = w.text[1:]
		w.cut = max(w.cut-1, -1)
	}
	switch unitPaths[key] {
	case searchPath:
		c.lookIn(w)
	case bindPaths:
		if source := w.fields(":"); len(source) > 0 {
			c.judge(source[0], ruleDir)
		}
	case onePath:
		c.judge(w, ruleRun)
		switch {
		case (key == "WorkingDirectory" || key == "RootDirectory") && w.cut >= 0 && !w.instanceOnly():
			c.unresolved()
		case key == "EnvironmentFile" && strings.ContainsAny(w.text, "*?["):
			env.unknown = true
			c.unresolved()
		case key == "EnvironmentFile" && w.cut >= 0:
			env.unknown = true
		case w.cut >= 0 || !path.IsAbs(w.text):
		case key == "WorkingDirectory":
			c.dirs = []string{w.text}
		case key == "RootDirectory":
			return strings.TrimSuffix(w.text, "/")
		case key == "EnvironmentFile":
			text, _ := h.text(w.text)
			for _, l := range unitLines(text) {
				if name, value, ok := strings.Cut(l, "="); ok {
					a := literal(strings.TrimSpace(name) + "=" + envValue(value))
					c.assign(a)
					env.assign(env.files, a)
				}
			}
		}
	}
	return ""
}

// unitEnv is what a unit's own settings give the variables that systemd substitutes into its Exec lines, in the order
// systemd applies them. Only a literal value is known, and an expansion, a glob or PAMName= that may change any name
// leaves no value known.
type unitEnv struct {
	vars, files map[string]sword
	unset       map[string]bool
	unknown     bool
}

func (e *unitEnv) lookup(name string) (string, bool) {
	v, ok := e.files[name]
	if !ok {
		v, ok = e.vars[name]
	}
	return v.text, ok && v.cut < 0 && !e.unknown && !e.unset[name]
}

// assign records the assignment w in m. A literal word that is not an assignment is ignored, as systemd ignores it, and
// one with an expansion may name any variable.
func (e *unitEnv) assign(m map[string]sword, w sword) {
	if name, value, ok := assignment(w); ok {
		m[name] = value
	} else if w.cut >= 0 {
		e.unknown = true
	}
}

// drop records the name of an UnsetEnvironment= word, NAME or NAME=VALUE. A name that a later reset of the list may
// give back stays unset here, which leaves it an expansion.
func (e *unitEnv) drop(w sword) {
	name, _, _ := strings.Cut(w.text, "=")
	if w.cut >= 0 && w.cut <= len(name) {
		e.unknown = true
		return
	}
	e.unset[name] = true
}

func (c *cmdLine) exec(e execCommand) {
	if !strings.Contains(e.flags, "|") {
		c.command(e.words)
		return
	}
	c.script(strings.Join(texts(e.words), " "))
}
