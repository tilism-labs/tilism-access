// Package progtab is the 1 table of the programs whose words can name the code they run: shells, interpreters, runners,
// loaders and common service tools. An option that an entry lacks is unknown to [Program.Read], which a caller treats
// as a refusal, so a missing option only ever makes a reader refuse more.
package progtab

import (
	"maps"
	"path"
	"slices"
	"strings"
)

type Kind uint8

// The kinds up to Starts take no value. The kinds from Value to Module take the rest of a short option's word, or else
// the next word. Each, Applet and Name are only ever operands.
const (
	Flag    Kind = iota + 1 // changes nothing about what code runs
	Isolate                 // keeps the program from finding code in its working directory, or beside its script when it has Beside
	Glued
	Starts // the words after it are a command that it starts

	Value
	Unjudged // a value that may change what runs, which no table reads (python -X, sudo -R, chroot's root)
	Path
	List
	Runs
	Script
	Code
	Command
	Module

	Each // a directory, every file of which it starts
	Applet
	Name // a name, or a file that it loads when the word holds a "/"
)

func (k Kind) TakesValue() bool { return k >= Value && k <= Module }

// Elements are the elements of a List value, in order. An empty one stays, since a search list reads it as the working
// directory.
func Elements(list string) []string { return strings.Split(list, ":") }

// Names is whether a value of kind k says what the program runs, after which every operand is data.
func (k Kind) Names() bool { return k >= Script && k <= Module }

// TakesCode is whether the program can be given the code that it runs as a script, inline code or a command line. Such
// a program reads its code from its input when its words give it none.
func (p Program) TakesCode() bool {
	takes := func(k Kind) bool { return k == Script || k == Code || k == Command }
	if slices.ContainsFunc(p.Operands, takes) {
		return true
	}
	return slices.ContainsFunc(slices.Collect(maps.Values(p.Options)), takes)
}

// BesideScript is where the program loads modules from beside script, whose links resolved to resolved: dirs whose every
// entry it may load and single files it reads, in the order it looks. A directory may be listed twice or inside another
// listed one, so a walker must skip a directory that it has seen.
func (p Program) BesideScript(script, resolved string) (dirs, files []string) {
	dir := path.Dir(resolved)
	switch p.Beside {
	case Alone:
	case ResolvedDir:
		return []string{dir}, nil
	case EachDir:
		if lexical := path.Dir(script); lexical != dir {
			return []string{lexical, dir}, nil
		}
		return []string{dir}, nil
	case ModuleChain:
		dirs = []string{dir}
		for d := dir; ; d = path.Dir(d) {
			// A directory named node_modules holds modules itself, and node looks for no node_modules inside one.
			if path.Base(d) != "node_modules" {
				dirs = append(dirs, path.Join(d, "node_modules"))
			}
			files = append(files, path.Join(d, "package.json"))
			if d == "/" {
				return dirs, files
			}
		}
	}
	return nil, nil
}

type Syntax uint8

const (
	// Getopt is POSIX getopt with long options: a word of short options is a cluster (-ne), in which a letter that takes
	// a value takes the rest of the word (-Ilib) or else the next word, and a long option takes the text after "=" or
	// else the next word.
	Getopt Syntax = iota
	// Shell is a shell's: every letter of a cluster is an option without a value (-ec), apart from -o, +o and bash's -O
	// and +O, which take the next word. A Command or Script letter (-c) makes the first operand its value.
	Shell
	// Words reads each option as a whole word (java -cp, gdb -ex, node --require). A value is the text after "=" or
	// else the next word.
	Words
)

type When uint8

const (
	Never When = iota
	Inline
	Always
)

// Beside is what an interpreter loads from beside its script, which no option names and which a program that finds
// nothing there (perl since 5.26, ruby) lacks.
type Beside uint8

const (
	Alone Beside = iota
	ResolvedDir
	ModuleChain // as ResolvedDir, and node_modules in it and in each directory above, and each package.json on that chain
	EachDir     // the directory of the script as written and the one of its resolved path
)

type Program struct {
	Syntax  Syntax
	Options map[string]Kind
	// Operands is the kind of each operand in turn, and the last one repeats. Once a value has said what the program
	// runs, every later operand is Value.
	Operands []Kind
	FromCWD  When
	Beside   Beside
	// FromTarget is that the program looks for what a module needs from where the module's link leads, so that what is
	// beside a link's target is loaded too. python's search starts at its script's own directory, so it lacks this.
	FromTarget bool
	// Extensions is that the program runs a script word that names no file as another file that begins with the word
	// (node runs main.js for main), so that a script word is only read as the file it names when that file is there.
	Extensions bool
	// Permutes is that an option may follow an operand (GNU getopt's default). Otherwise the options end at the first
	// operand, so that a runner's command's own options are the command's.
	Permutes bool
	// CodeEnds is that the options end at a Code, Command or Module value, as python's do: the words after it are data.
	CodeEnds bool
	// Dash is that a lone "-" is an option without a value (su's login flag) and not an operand.
	Dash bool
	// Feeds is that the program it starts gets more words from its input (xargs), which no reader sees.
	Feeds   bool
	Default string
	Shebang bool
	// Prompts is the options after whose code the program goes on to read more code from its input (sqlite3 -cmd, gdb
	// -ex), so their values never say what it runs, and Batch the flags after which it reads no more (gdb -batch). Read
	// marks each value of a Prompts option Word.Prompts unless a Batch flag is given.
	Prompts, Batch []string
}

type Word struct {
	Kind    Kind
	Text    string
	Option  string
	Rest    []string
	At      int
	Prompts bool
}

type Unread struct {
	Word, Rule string
}

const (
	RuleUnknown = "is an option that the table of its program does not know"
	RuleNoValue = "is an option that needs a value and has none"
	RuleValue   = "is an option that takes no value"
	RuleOperand = "is an operand of a program that takes none"
)

// Lookup is the table's entry for the program at p, matched by its base name in lower case, as it is and without what
// follows its first "." or "-" and its trailing version digits. A name that merely starts like an entry's matches that
// entry, which only makes a reader refuse more.
func Lookup(p string) (name string, prog Program, ok bool) {
	base := strings.ToLower(path.Base(p))
	beforeDot, _, _ := strings.Cut(base, ".")
	beforeDash, _, _ := strings.Cut(base, "-")
	for _, c := range []string{base, beforeDot, beforeDash} {
		for _, n := range []string{c, strings.TrimRight(c, "0123456789.")} {
			if prog, ok := table[n]; ok {
				return n, prog, true
			}
		}
	}
	return "", Program{}, false
}

// Read reads words, the words after the program, as the program's option parser does. It gives each value and operand
// with its kind, and isolated says that an Isolate option was given. A word of kind Starts or Applet ends the reading,
// with the rest of the words in it. bad says instead why the words cannot be read.
func (p Program) Read(words []string) (got []Word, isolated bool, bad Unread) {
	r := p.read(words, false)
	return r.got, r.isolated, r.bad
}

// Skim reads words as Read does but never refuses: an option that the table does not know is taken as a flag, an option
// whose value is missing has none, and an operand of a program that takes none is a Name.
func (p Program) Skim(words []string) []Word {
	return p.read(words, true).got
}

func (p Program) read(words []string, skim bool) reading {
	r := reading{p: p, words: words, options: true, skim: skim}
	for r.i < len(r.words) && r.bad.Rule == "" && !r.done {
		r.next()
	}
	if r.bad.Rule == "" && r.pending != 0 {
		r.unread(Unread{r.pendingOption, RuleNoValue})
	}
	for i, w := range r.got {
		r.got[i].Prompts = !r.batch && w.Option != "" && slices.Contains(p.Prompts, w.Option)
	}
	return r
}

type reading struct {
	p              Program
	words          []string
	i              int
	got            []Word
	isolated       bool
	batch          bool
	bad            Unread
	skim           bool
	done           bool
	options, given bool
	operand        int
	pending        Kind
	pendingOption  string
}

func (r *reading) next() {
	w := r.words[r.i]
	switch {
	case r.options && w == "--":
		r.options = false
		r.i++
	case r.options && r.p.Dash && w == "-":
		r.i++
	case r.options && len(w) > 1 && (w[0] == '-' || r.p.Syntax == Shell && w[0] == '+'):
		r.i++
		r.option(w)
	default:
		r.operandWord(w)
	}
}

func (r *reading) option(w string) {
	if strings.HasPrefix(w, "--") || r.p.Syntax == Words {
		name, value, glued := strings.Cut(w, "=")
		k, known := r.p.Options[name]
		switch {
		case !known || !k.option():
			r.unread(Unread{name, RuleUnknown})
		case glued && !k.TakesValue():
			r.unread(Unread{name, RuleValue})
		case glued:
			r.add(k, name, value)
		default:
			r.take(k, name)
		}
		return
	}
	for j := 1; j < len(w) && r.bad.Rule == "" && !r.done; j++ {
		name := w[:1] + w[j:j+1]
		k, known := r.p.Options[name]
		if !known && w[0] == '+' {
			k, known = r.p.Options["-"+w[j:j+1]]
		}
		switch {
		case !known || !k.option():
			r.unread(Unread{name, RuleUnknown})
		case r.p.Syntax == Shell && (k == Command || k == Script):
			r.pending, r.pendingOption = k, name
		case k == Glued:
			return
		case k.TakesValue() && j+1 < len(w):
			r.add(k, name, w[j+1:])
			return
		default:
			r.take(k, name)
			if k.TakesValue() || k == Starts {
				return
			}
		}
	}
}

func (k Kind) option() bool { return k >= Flag && k <= Module }

func (r *reading) unread(u Unread) {
	if !r.skim {
		r.bad = u
	}
}

func (r *reading) take(k Kind, name string) {
	switch {
	case k == Isolate:
		r.isolated = true
	case k == Flag && slices.Contains(r.p.Batch, name):
		r.batch = true
	case k == Starts:
		r.got = append(r.got, Word{Kind: Starts, Option: name, Rest: r.words[r.i:], At: r.i})
		r.done = true
	case !k.TakesValue():
	case r.i >= len(r.words):
		r.unread(Unread{name, RuleNoValue})
	default:
		r.i++
		r.add(k, name, r.words[r.i-1])
	}
}

func (r *reading) add(k Kind, name, v string) {
	r.got = append(r.got, Word{Kind: k, Text: v, Option: name, At: r.i - 1})
	if k.Names() && !slices.Contains(r.p.Prompts, name) {
		r.given = true
		if r.p.CodeEnds && k != Script {
			r.options = false
		}
	}
}

func (r *reading) operandWord(w string) {
	if !r.p.Permutes {
		r.options = false
	}
	var k Kind
	switch {
	case r.pending != 0:
		k, r.pending = r.pending, 0
	case r.given:
		k = Value
	case len(r.p.Operands) == 0 && r.skim:
		k = Name
	case len(r.p.Operands) == 0:
		r.bad = Unread{w, RuleOperand}
		return
	default:
		k = r.p.Operands[min(r.operand, len(r.p.Operands)-1)]
		r.operand++
	}
	if k == Starts || k == Applet {
		r.got = append(r.got, Word{Kind: k, Text: w, Rest: r.words[r.i:], At: r.i})
		r.done = true
		return
	}
	r.i++
	r.got = append(r.got, Word{Kind: k, Text: w, At: r.i - 1})
	r.given = r.given || k.Names()
}
