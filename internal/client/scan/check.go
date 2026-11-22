package scan

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ErrNotReadOnly is the refusal of a script that is outside the collector's grammar (see [CheckReadOnly]).
var ErrNotReadOnly = errors.New("scan: the collector is not read-only")

// CheckReadOnly proves by its syntax tree that script keeps to the collector's grammar, which is small enough that a
// script in it can only read and print hex. The host's bytes only ever reach it as the values of quoted expansions.
func CheckReadOnly(script string) error {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(strings.NewReader(script), "collect.sh")
	if err == nil {
		err = checkStmts(file.Stmts, true)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotReadOnly, err)
	}
	return nil
}

type word struct {
	text  string
	param bool
}

// rule says how 1 command may be called. With fixed set, its arguments must be 1 of those lists exactly. Otherwise each
// literal that starts with a dash must be in long, `--` when dashdash is set, or be made of the letters of short, which
// may be clustered (`-Ei`).
type rule struct {
	fixed    [][]string
	short    string
	long     []string
	dashdash bool     // a quoted parameter may stand after a literal `--`
	valued   []string // options whose value may be a quoted parameter: the (command, option) pairs of the grammar
	params   bool     // a quoted parameter may stand anywhere (`[`, whose only effect is its exit status)
	format   bool     // a quoted parameter may stand after the first argument, the literal format (printf)
	quiet    bool     // the command never writes to stdout, so it may stand where stdout is the script's output
	check    func(args []word) error
}

// odArgs is the 1 way that od may run: every byte as 2 hex digits, with no address and no line skipped.
var odArgs = []string{"-An", "-v", "-tx1"}

// rules are the commands that the collector may run, with the options of each that only read. Anything else is refused,
// including every command that writes or runs another program.
var rules = map[string]rule{
	"hostname": {fixed: [][]string{nil}}, "uname": {fixed: [][]string{{"-sr"}, {"-s"}}}, "ssh": {fixed: [][]string{{"-V"}}},
	"od": {fixed: [][]string{odArgs}}, "awk": {fixed: [][]string{{loginDigest}}}, "continue": {fixed: [][]string{nil}, quiet: true},
	"getent": {fixed: [][]string{{"passwd"}, {"shadow"}}}, "ss": {fixed: [][]string{{"-H", "-lntup"}}},
	"netstat": {fixed: [][]string{{"-lntup"}}}, "ps": {fixed: [][]string{{"-eo", "comm="}}},
	"getcap":     {fixed: [][]string{{"-r", "/usr", "/bin", "/sbin", "/opt", "/usr/local"}}},
	"journalctl": {fixed: [][]string{slices.Concat([]string{"--no-pager", "-o", "short-iso", "-q"}, journalMatch())}},
	"systemctl":  {fixed: [][]string{{"list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"}}},
	"mount":      {fixed: [][]string{{"-p"}}},
	"tailscale":  {fixed: [][]string{{"version"}, {"debug", "prefs"}}},
	"cat":        {dashdash: true}, "stat": {short: "cf", dashdash: true}, "readlink": {short: "f", dashdash: true},
	"id": {short: "unG", dashdash: true}, "head": {short: "nc"}, "grep": {short: "Eivo"}, "tr": {}, "sort": {short: "u"},
	"cut":    {short: "df", valued: []string{"-f"}},
	"find":   {long: []string{"-xdev", "-path", "-prune", "-o", "-type", "-perm", "-4000", "-print0", "-maxdepth", "-name"}},
	"sshd":   {short: "TC", valued: []string{"-C"}, check: sshdTests},
	"printf": {format: true}, "[": {short: "nzfLs", params: true, quiet: true},
	"read": {short: "r", quiet: true, check: readNames}, "export": {fixed: [][]string{{"LC_ALL"}}, quiet: true},
	"timeout": timeoutRule,
}

// timeoutRule holds timeout to [readAsAccount]. Its own options are refused by [timeoutRuns], so the options and values
// that this rule allows are those of the commands that timeout runs there.
var timeoutRule = rule{
	short: "ugG", long: []string{"--reuid", "--regid", "--clear-groups"}, dashdash: true,
	valued: []string{"--reuid", "--regid", "-u", "-g", "-G"}, check: timeoutRuns,
}

// headLine is the 1 format that printf may write to the script's output.
var headLine = regexp.MustCompile(`^=== [a-z-]+( [a-z_-]+)?\\n$`)

func checkStmts(list []*syntax.Stmt, out bool) error {
	for _, s := range list {
		if err := checkStmt(s, out, false); err != nil {
			return err
		}
	}
	return nil
}

// checkStmt judges 1 statement. out says that its stdout is the script's output, which only [checkCall] lets od or a
// head line write to, and fed that `head -n N` feeds it, which a while loop needs.
func checkStmt(s *syntax.Stmt, out, fed bool) error {
	if s.Negated || s.Background || s.Coprocess {
		return errors.New("`!`, `&` and coprocesses are outside the grammar")
	}
	out, err := checkRedirects(s.Redirs, out)
	if err != nil {
		return err
	}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		return checkCall(c, out)
	case *syntax.Block:
		return checkStmts(c.Stmts, out)
	case *syntax.BinaryCmd:
		switch c.Op {
		case syntax.AndStmt, syntax.OrStmt:
			return checkStmts([]*syntax.Stmt{c.X, c.Y}, out)
		case syntax.Pipe:
			return checkPipeline(slices.Concat(pipeline(c.X), pipeline(c.Y)), out)
		case syntax.PipeAll: // bash's |&, which POSIX mode does not parse
		}
	case *syntax.IfClause:
		return checkIf(c, out)
	case *syntax.ForClause:
		return checkFor(c, out)
	case *syntax.CaseClause:
		return checkCase(c, out)
	case *syntax.WhileClause:
		switch {
		case !fed:
			return errors.New("a while loop that `head -n N` does not feed")
		case c.Until || len(c.Cond) != 1 || !isRead(c.Cond[0]):
			return errors.New("a while loop that is not `while read -r NAME...`")
		}
		return checkStmts(slices.Concat(c.Cond, c.Do), out)
	}
	return fmt.Errorf("%T is outside the grammar", s.Cmd)
}

// checkRedirects allows the redirections that cannot write a file, and returns whether stdout is still the output.
// Stderr may never reach the output, since only [checkCall]'s 2 writers may.
func checkRedirects(rs []*syntax.Redirect, out bool) (bool, error) {
	errOut := false
	for _, r := range rs {
		fd := "1"
		if r.N != nil {
			fd = r.N.Value
		}
		target, err := literal(r.Word)
		switch {
		case err != nil || r.Hdoc != nil:
			return false, fmt.Errorf("redirection %q is not to or from /dev/null", r.Op)
		case r.Op == syntax.RdrIn && r.N == nil && target == "/dev/null":
		case r.Op == syntax.RdrOut && fd == "1" && target == "/dev/null":
			out = false
		case r.Op == syntax.RdrOut && fd == "2" && target == "/dev/null":
			errOut = false
		case r.Op == syntax.DplOut && fd == "2" && target == "1":
			errOut = out
		default:
			return false, fmt.Errorf("redirection %q is not to or from /dev/null", r.Op)
		}
	}
	if errOut {
		return false, errors.New("stderr reaches the output")
	}
	return out, nil
}

func pipeline(s *syntax.Stmt) []*syntax.Stmt {
	if b, ok := s.Cmd.(*syntax.BinaryCmd); ok && b.Op == syntax.Pipe && len(s.Redirs) == 0 && !s.Negated {
		return slices.Concat(pipeline(b.X), pipeline(b.Y))
	}
	return []*syntax.Stmt{s}
}

// checkPipeline judges the commands of a pipe, of which only the last writes where the pipe does. A while loop must read
// from `head -n N`, which bounds it by the literal N whatever the host sends.
func checkPipeline(cmds []*syntax.Stmt, out bool) error {
	for i, s := range cmds {
		if err := checkStmt(s, out && i == len(cmds)-1, i > 0 && isHeadN(cmds[i-1])); err != nil {
			return err
		}
	}
	return nil
}

func literalCall(s *syntax.Stmt) []string {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Assigns) > 0 || len(s.Redirs) > 0 {
		return nil
	}
	var words []string
	for _, a := range c.Args {
		text, err := literal(a)
		if err != nil {
			return nil
		}
		words = append(words, text)
	}
	return words
}

func isHeadN(s *syntax.Stmt) bool {
	w := literalCall(s)
	return len(w) == 3 && w[0] == "head" && w[1] == "-n" && w[2] != "" && strings.Trim(w[2], digits) == ""
}

func isRead(s *syntax.Stmt) bool {
	w := literalCall(s)
	return len(w) >= 3 && w[0] == "read" && w[1] == "-r"
}

func checkIf(c *syntax.IfClause, out bool) error {
	if err := checkStmts(slices.Concat(c.Cond, c.Then), out); err != nil || c.Else == nil {
		return err
	}
	return checkIf(c.Else, out)
}

// checkFor allows only a loop over literals, so the script fixes how many times it runs; the grammar has no loop over a
// parameter.
func checkFor(c *syntax.ForClause, out bool) error {
	it, ok := c.Loop.(*syntax.WordIter)
	if !ok || c.Select || !ownName(it.Name.Value) {
		return errors.New("a loop that is not `for NAME in LITERALS`, or that sets a name that is not the collector's own")
	}
	for _, item := range it.Items {
		if _, err := literal(item); err != nil {
			return err
		}
	}
	return checkStmts(c.Do, out)
}

func checkCase(c *syntax.CaseClause, out bool) error {
	if w, err := classify(c.Word, false); err != nil || !w.param {
		return errors.New("case is not on a quoted parameter")
	}
	for _, item := range c.Items {
		if item.Op != syntax.Break {
			return errors.New("a case item that does not end with ;;")
		}
		for _, p := range item.Patterns {
			if w, err := classify(p, true); err != nil || w.param {
				return errors.New("a case pattern is not a literal")
			}
		}
		if err := checkStmts(item.Stmts, out); err != nil {
			return err
		}
	}
	return nil
}

func checkCall(c *syntax.CallExpr, out bool) error {
	if len(c.Args) == 0 {
		for _, a := range c.Assigns {
			if err := checkAssign(a); err != nil {
				return err
			}
		}
		return nil
	}
	if len(c.Assigns) > 0 {
		return errors.New("an assignment before a command changes that command's environment")
	}
	words := make([]word, len(c.Args))
	for i, a := range c.Args {
		w, err := classify(a, false)
		if err != nil {
			return err
		}
		words[i] = w
	}
	name, args := words[0].text, words[1:] // a parameter's name is "", which no rule has
	if out && !rules[name].quiet && name != "od" && (name != "printf" || len(args) != 1 || args[0].param || !headLine.MatchString(args[0].text)) {
		return fmt.Errorf("%s writes to the output, where only od and a printf of a head line may", name)
	}
	return checkCommand(name, args)
}

func checkCommand(name string, args []word) error {
	r, listed := rules[name]
	if !listed {
		return fmt.Errorf("command %q is not a reading command", name)
	}
	if r.fixed != nil {
		if !slices.ContainsFunc(r.fixed, func(want []string) bool { return wordsAre(args, want) }) {
			return fmt.Errorf("%s is not called with 1 of its fixed argument lists", name)
		}
		return nil
	}
	for i, a := range args {
		switch {
		case a.param && !r.takesParam(args, i):
			return fmt.Errorf("%s: an expansion stands where it could be an option", name)
		case !a.param && strings.HasPrefix(a.text, "-") && !r.allows(a.text):
			return fmt.Errorf("%s: flag %q is not a reading flag", name, a.text)
		}
	}
	if r.check != nil {
		return r.check(args)
	}
	return nil
}

// takesParam says whether the quoted parameter at args[i] stands where it can only be an operand or an option's value.
func (r rule) takesParam(args []word, i int) bool {
	before := args[:i]
	return r.params || (r.format && i > 0) ||
		(r.dashdash && slices.ContainsFunc(before, func(w word) bool { return !w.param && w.text == "--" })) ||
		(i > 0 && !args[i-1].param && slices.Contains(r.valued, args[i-1].text))
}

func (r rule) allows(w string) bool {
	if slices.Contains(r.long, w) || (w == "--" && r.dashdash) {
		return true
	}
	return len(w) > 1 && !strings.HasPrefix(w, "--") && strings.Trim(w[1:], r.short) == ""
}

func wordsAre(args []word, want []string) bool {
	return slices.EqualFunc(args, want, func(a word, w string) bool { return a.param == (w == "") && a.text == w })
}

// readAsAccount are the only commands that `timeout` may run: the open of 1 key file by the account that owns it, so that a
// root scan's open of a path the account can steer has no more rights than the account's. FreeBSD chroot -u drops root's
// supplementary groups only when given -G, so -G names the account's own group.
var readAsAccount = [][]string{
	{"setpriv", "--reuid", "", "--regid", "", "--clear-groups", "--", "cat", "--", ""},
	{"chroot", "-u", "", "-g", "", "-G", "", "/", "cat", "--", ""},
}

// timeoutRuns holds `timeout` to its 1 use, a limit of seconds above 0 (0 means no limit) before a form of [readAsAccount].
func timeoutRuns(args []word) error {
	if len(args) == 0 || args[0].param || strings.Trim(args[0].text, digits) != "" || strings.Trim(args[0].text, "0") == "" {
		return errors.New("timeout runs only with a literal limit of seconds above 0")
	}
	if !slices.ContainsFunc(readAsAccount, func(want []string) bool { return wordsAre(args[1:], want) }) {
		return errors.New("timeout runs only a read of 1 file as the account that owns it")
	}
	return nil
}

// sshdTests holds sshd to its test mode, which only prints the configuration. Without -T it would start a daemon.
func sshdTests(args []word) error {
	if len(args) == 0 || args[0].param || args[0].text != "-T" {
		return errors.New("sshd runs only as `sshd -T`")
	}
	return nil
}

// readNames is the check of read: every name it sets is the collector's own.
func readNames(args []word) error {
	for _, a := range args {
		if !strings.HasPrefix(a.text, "-") && (a.param || !ownName(a.text)) {
			return fmt.Errorf("read sets %q, which is not the collector's own name", a.text)
		}
	}
	return nil
}

// ownNames are the variables that the collector sets, and no other name may be set. A plain assignment to a name that the
// host's environment exported changes the environment of every command after it, which a check cannot see.
var ownNames = []string{"LC_ALL", "ME", "OS", "PASSWD", "UNITS", "DROPINS", "CRONS", "SCRIPTS", "CANDS", "spec", "why", "u", "uid", "gid", "home", "p",
	"f", "base", "rel", "level", "part", "where", "link", "drop", "tool", "mode", "rootssh", "sshdir"}

func ownName(name string) bool { return slices.Contains(ownNames, name) }

// checkAssign allows an assignment of a literal, a double-quoted mix of literals and parameters, or 1 command
// substitution, to a name of [ownNames]. PATH may be set to [hostPath] and nothing else.
func checkAssign(a *syntax.Assign) error {
	if a.Append || a.Naked || a.Index != nil || a.Array != nil {
		return errors.New("an assignment that is not NAME=VALUE")
	}
	if a.Name.Value == "PATH" {
		if text, err := literal(a.Value); err != nil || text != hostPath {
			return errors.New("an assignment to PATH that is not the collector's")
		}
		return nil
	}
	if !ownName(a.Name.Value) {
		return fmt.Errorf("an assignment to %s, which is not the collector's own name", a.Name.Value)
	}
	if a.Value == nil {
		return nil
	}
	if len(a.Value.Parts) == 1 {
		switch p := a.Value.Parts[0].(type) {
		case *syntax.CmdSubst:
			return checkStmts(p.Stmts, false)
		case *syntax.DblQuoted:
			for _, qp := range p.Parts {
				if err := checkQuotedPart(qp); err != nil || p.Dollar {
					return errors.New("an assigned word that is not literals and parameters")
				}
			}
			return nil
		}
	}
	_, err := literal(a.Value)
	return err
}

// classify reads w as a literal or as 1 double-quoted parameter. pattern allows the glob characters of a case pattern,
// which match a word and never expand to file names.
func classify(w *syntax.Word, pattern bool) (word, error) {
	if len(w.Parts) == 1 {
		if q, ok := w.Parts[0].(*syntax.DblQuoted); ok && len(q.Parts) == 1 {
			if _, isParam := q.Parts[0].(*syntax.ParamExp); isParam {
				return word{param: true}, checkQuotedPart(q.Parts[0])
			}
		}
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.Lit:
			bad := "\\~*?["
			if pattern {
				bad = "\\~"
			}
			if strings.ContainsAny(p.Value, bad) && p.Value != "[" {
				return word{}, fmt.Errorf("the word %q holds a glob, a ~ or a backslash", p.Value)
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return word{}, errors.New("a $'...' word")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok || p.Dollar || strings.Contains(lit.Value, `\`) {
					return word{}, errors.New("a double-quoted word that is not 1 parameter or a literal")
				}
				b.WriteString(lit.Value)
			}
		default:
			return word{}, fmt.Errorf("an unquoted expansion (%T)", p)
		}
	}
	return word{text: b.String()}, nil
}

func literal(w *syntax.Word) (string, error) {
	if w == nil {
		return "", errors.New("no word")
	}
	got, err := classify(w, false)
	if err == nil && got.param {
		err = errors.New("an expansion where a literal must be")
	}
	return got.text, err
}

// checkQuotedPart allows a literal without a backslash, and a parameter by its name, alone or with a literal prefix or
// suffix taken off.
func checkQuotedPart(p syntax.WordPart) error {
	switch p := p.(type) {
	case *syntax.Lit:
		if !strings.Contains(p.Value, `\`) {
			return nil
		}
	case *syntax.ParamExp:
		if p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Names != 0 || !variableName.MatchString(p.Param.Value) {
			break
		}
		if p.Exp == nil {
			return nil
		}
		if _, err := literal(p.Exp.Word); err == nil && (p.Exp.Op == syntax.RemSmallPrefix || p.Exp.Op == syntax.RemSmallSuffix) {
			return nil
		}
	}
	return errors.New("a quoted part that is not a literal or a parameter with a literal taken off")
}

// variableName excludes special and positional parameters from a word.
var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

const digits = "0123456789"

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
