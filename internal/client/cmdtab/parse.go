package cmdtab

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/machine"
)

// globals are the flags every command takes, as a function so that no caller can change them.
func globals() []Flag {
	return []Flag{
		{Name: "state", Kind: String, Value: "DIR", Help: "the owner state directory"},
		{Name: "agent-dir", Kind: String, Value: "DIR", Help: "the agent directory"},
		{Name: "quiet", Kind: Bool, Help: "print only errors and the one result line"},
		{Name: "help", Kind: Bool, Help: "print this help (-h)"},
	}
}

// lookup finds a flag of the entry, or a global one when e is nil. A command offers --json only when it has an
// output type.
func lookup(e *Entry, name string) (Flag, bool) {
	if name == "h" {
		name = "help"
	}
	all := globals()
	if e != nil {
		all = append(all, e.allFlags()...)
	}
	for _, f := range all {
		if f.Name == name {
			return f, true
		}
	}
	return Flag{}, false
}

type parsed struct {
	entry *Entry
	noun  string
	help  bool
	call  Call
}

func isFlag(tok string) bool { return len(tok) > 1 && tok[0] == '-' }

func (t Table) parse(args []string) (*parsed, error) {
	p := &parsed{call: Call{flags: map[string][]string{}}}
	i, err := p.scan(nil, args, true)
	if err != nil || i == len(args) {
		return p, err
	}
	rest := args[i:]
	var used int
	p.entry, used = t.resolve(rest)
	if p.entry == nil {
		return p, t.refuseOrNoun(p, rest)
	}
	rest = rest[used:]
	if p.entry.Raw == RawPass {
		// Everything after the name belongs to the program the command passes it to, but a lone help flag is ours.
		if len(rest) > 0 && slices.Contains([]string{"-h", "-help", "--help"}, rest[0]) {
			p.help = true
		} else {
			p.call.Raw = rest
		}
		return p, nil
	}
	_, err = p.scan(p.entry, rest, false)
	return p, err
}

// resolve finds the command named by the first 1 or 2 words, preferring 2 (`host add` over `host`), and returns how
// many words it used.
func (t Table) resolve(words []string) (*Entry, int) {
	for n := min(2, len(words)); n >= 1; n-- {
		if e := t.find(strings.Join(words[:n], " ")); e != nil {
			return e, n
		}
	}
	return nil, 0
}

func (t Table) refuseOrNoun(p *parsed, rest []string) error {
	if t.isNoun(rest[0]) {
		p.noun = rest[0]
		_, err := p.scan(nil, rest[1:], false)
		return err
	}
	return fmt.Errorf("%w %q. Run tlmaccess help to list the commands", ErrUnknownCommand, rest[0])
}

// scan reads flags and positionals into p. With stop set it returns at the first positional, which is how the
// command name is found among the global flags.
func (p *parsed) scan(e *Entry, args []string, stop bool) (int, error) {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--":
			if stop {
				return i + 1, nil
			}
			p.positional(e, args[i+1:]...)
			return len(args), nil
		case !isFlag(tok):
			if stop {
				return i, nil
			}
			p.positional(e, tok)
		default:
			used, err := p.takeFlag(e, args[i:])
			if err != nil {
				return 0, err
			}
			i += used
		}
	}
	return len(args), nil
}

// takeFlag reads the flag at args[0], with its values, into p. A flag the entry doesn't know is left to the handler of
// a RawGrammar command and refused for any other.
func (p *parsed) takeFlag(e *Entry, args []string) (int, error) {
	tok := args[0]
	name, val, eq := machine.SplitFlag(tok)
	f, ok := lookup(e, name)
	switch {
	case !ok && e != nil && e.Raw == RawGrammar:
		p.call.Raw = append(p.call.Raw, tok)
		return 0, nil
	case !ok:
		hint := "tlmaccess help"
		if e != nil {
			hint += " " + e.Name
		}
		return 0, fmt.Errorf("%w %s. Run %s to list the flags", ErrUnknownFlag, machine.ShownFlag(tok), hint)
	}
	vals, used, err := flagValues(f, tok, val, eq, args[1:])
	if err != nil {
		return 0, err
	}
	p.set(f, vals)
	return used, nil
}

// flagValues takes the values of f, from "--name=value" or from the arguments that follow it. A value may start with a
// dash, as Go's flag package allows.
func flagValues(f Flag, tok, val string, eq bool, next []string) ([]string, int, error) {
	n := f.arity()
	var vals []string
	used := 0
	switch {
	case eq && n == 1:
		vals = []string{val}
	case eq && n == 0:
		return nil, 0, fmt.Errorf("%w: --%s takes no value. Write --%s alone", ErrFlagValue, f.Name, f.Name)
	case eq:
		return nil, 0, fmt.Errorf("%w: --%s takes %d values. Write them as separate arguments, without =, as in --%s %s",
			ErrFlagValue, f.Name, n, f.Name, f.Value)
	case len(next) < n:
		values, them := "values", "them"
		if n == 1 {
			values, them = "value", "it"
		}
		return nil, 0, fmt.Errorf("%w: --%s needs %d %s (%s), and %d came. Write %s after the flag, as in --%s %s",
			ErrFlagValue, f.Name, n, values, f.Value, len(next), them, f.Name, f.Value)
	default:
		vals, used = next[:n], n
	}
	if f.Kind == Int {
		for _, v := range vals {
			if _, err := strconv.Atoi(v); err != nil {
				return nil, 0, fmt.Errorf("%w: %s wants a whole number, not %q", ErrFlagValue, tok, v)
			}
		}
	}
	return vals, used, nil
}

func (p *parsed) set(f Flag, vals []string) {
	switch f.Name {
	case "help":
		p.help = true
	case "state":
		p.call.State = vals[0]
	case "agent-dir":
		p.call.AgentDir = vals[0]
	case "quiet":
		p.call.Quiet = true
	default:
		held, again := p.call.flags[f.Name]
		if again {
			p.call.repeated = append(p.call.repeated, f.Name)
		}
		if f.Repeat || f.KeepEvery {
			vals = append(held, vals...)
		}
		p.call.flags[f.Name] = vals
	}
}

func (p *parsed) positional(e *Entry, args ...string) {
	if e != nil && e.Raw == RawGrammar {
		p.call.Raw = append(p.call.Raw, args...)
	} else {
		p.call.Args = append(p.call.Args, args...)
	}
}
