package lockout

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	pamDir     = "/etc/pam.d"
	pamService = "sshd"
)

// pamPasses are the modules of an account stack that judge an account by nothing of the connection and, for an account
// that sshd lets in, admit it. The list is an allow-list.
var pamPasses = []string{"pam_unix", "pam_permit", "pam_localuser", "pam_nologin"}

var pamOriginItems = []string{"rhost", "ruser"}

// isOriginItem is whether a names an item of [pamOriginItems] in any case, since pam_succeed_if compares its field names
// with strcasecmp.
func isOriginItem(a string) bool {
	return slices.ContainsFunc(pamOriginItems, func(item string) bool { return strings.EqualFold(a, item) })
}

type pamLine struct {
	module  string
	args    []string
	actions map[string]string
	sub     *pamStack
	site    sshdconf.Site
}

type pamStack []pamLine

const (
	pamAccount = "account"
	pamSession = "session"
)

// pamRefusals are the reasons that PAM's stacks for sshd, which under UsePAM yes run after sshd lets a login in, could
// turn away a key login of a: the account stack's and then the session stack's.
func (c Checker) pamRefusals(ctx context.Context, a account) []string {
	return append(c.accountRefusals(ctx, a), c.sessionRefusals()...)
}

// sessionRefusals are the reasons of sshd's PAM session stack, since sshd ends a login whose pam_open_session fails. The
// stack is judged for origin only, since stock stacks hold many modules that no list could name and none reads the
// connection.
func (c Checker) sessionRefusals() []string {
	_, reasons := c.pamRead(pamSession)
	return reasons
}

func (c Checker) pamRead(kind string) (pamStack, []string) {
	budget := sshdconf.MaxFiles
	var reasons []string
	stack := c.pamStack(kind, path.Join(pamDir, pamService), 0, &budget, &reasons)
	if l, bad := stack.badJump(); bad {
		reasons = append(reasons, "PAM's "+kind+" stack has a jump past its end ("+l.site.String()+")")
	}
	return stack, reasons
}

// accountRefusals are the reasons of sshd's PAM account stack: each module that is neither on [pamPasses] nor an
// origin-blind pam_succeed_if or pam_listfile, each line or file that can't be read, a jump past the end, and otherwise
// the line at which a path of a's ends in failure. access.conf is not read, so pam_access refuses whatever it holds.
func (c Checker) accountRefusals(ctx context.Context, a account) []string {
	file := path.Join(pamDir, pamService)
	stack, reasons := c.pamRead(pamAccount)
	if len(reasons) > 0 {
		return reasons
	}
	if fails, _ := stack.ends(true); len(fails) > 0 {
		if at := fails[0]; at >= 0 && at < len(stack) {
			return []string{"PAM's account stack turns it away at " + names.Plain(stack[at].module, maxKeyword) + " (" + stack[at].site.String() + ")"}
		}
		return []string{"no module of PAM's account stack admits it (" + file + ")"}
	}
	// The shadow entry is read only when pam_unix's answer decides the stack.
	if fails, _ := stack.ends(false); len(fails) == 0 {
		return nil
	}
	if why := c.shadowFact(ctx, a, time.Now()); why != "" {
		return []string{why}
	}
	return nil
}

// pamStack is the lines of kind of file and of the files that its include, substack and @include lines name, in pamDir.
// A line that can't be read, a module that can't pass a stack of kind and a file that can't be read are added to
// reasons.
func (c Checker) pamStack(kind, file string, depth int, budget *int, reasons *[]string) pamStack {
	lines, err := c.Config.Read(file, depth, budget)
	if err != nil {
		*reasons = append(*reasons, "PAM's "+kind+" stack can't be read at "+names.Plain(file, maxReadError)+": "+names.Plain(err.Error(), maxReadError))
		return nil
	}
	var stack pamStack
	refuse := func(at sshdconf.Site, why string) {
		*reasons = append(*reasons, "PAM's "+kind+" stack has "+why+" ("+at.String()+")")
	}
	include := func(at sshdconf.Site, name string, d int) pamStack {
		if name == "" || strings.ContainsRune(name, '/') {
			refuse(at, "an include outside "+pamDir)
			return nil
		}
		return c.pamStack(kind, path.Join(pamDir, name), d, budget, reasons)
	}
	for _, pl := range pamWords(lines) {
		at, words := sshdconf.Site{File: file, Line: pl.line}, pl.words
		if pl.odd != "" {
			refuse(at, pl.odd)
			continue
		}
		// Debian's @include matches with strcasecmp and reads only the word after it.
		if strings.EqualFold(words[0], "@include") {
			stack = append(stack, include(at, strings.Join(words[1:min(2, len(words))], ""), depth+1)...)
			continue
		}
		if !strings.EqualFold(strings.TrimPrefix(words[0], "-"), kind) {
			continue
		}
		if len(words) == 3 && strings.EqualFold(words[1], "include") {
			stack = append(stack, include(at, words[2], depth+1)...)
			continue
		}
		if len(words) == 3 && strings.EqualFold(words[1], "substack") {
			sub := include(at, words[2], depth+1)
			if l, bad := sub.badJump(); bad {
				refuse(l.site, "a jump past the end of its substack")
			}
			stack = append(stack, pamLine{module: "substack " + words[2], actions: pamSimple["required"], sub: &sub, site: at})
			continue
		}
		control, rest, ok := pamControl(words[1:])
		if !ok || len(rest) == 0 {
			refuse(at, "a control that can't be resolved")
			continue
		}
		l := pamLine{module: strings.TrimSuffix(path.Base(rest[0]), ".so"), args: rest[1:], actions: control, site: at}
		switch {
		case strings.Contains(rest[0], "/"):
			// A path names a file that the judgement can't tell is the module of its base name, and a module that PAM
			// can't load fails or, under `-`, is skipped.
			refuse(at, "a module named by a path")
		case slices.ContainsFunc(l.args, func(a string) bool { return strings.ContainsAny(a, "[]") }):
			// Linux-PAM reads `[...]` in a module's arguments as 1 quoted argument, which the judgement does not unquote.
			refuse(at, "a module argument with a bracket")
		case !l.passes(kind):
			refuse(at, names.Plain(l.module, maxKeyword)+", which can turn it away by where it logs in from")
		}
		stack = append(stack, l)
	}
	return stack
}

type pamLineWords struct {
	line  int
	words []string
	odd   string
}

// pamBlanks are the characters that split the words of a PAM line and that a backslash may be followed by. A carriage
// return or a form feed is part of a word, so a module whose path holds one is a module that no list names.
const pamBlanks = " \t\n"

// pamWords are the words of each line of a PAM file that is not blank or a comment, as Linux-PAM assembles them: a `#`
// ends the line, and a backslash at the end of a physical line goes on in the next. A blank or comment line after a
// backslash, or a file that ends after one, is odd.
func pamWords(lines []string) []pamLineWords {
	var out []pamLineWords
	var joined string
	start := 0
	for i, line := range lines {
		body, _, comment := strings.Cut(line, "#")
		trimmed := strings.TrimRight(body, pamBlanks)
		blank := strings.Trim(trimmed, pamBlanks) == ""
		switch {
		case blank && joined != "":
			out = append(out, pamLineWords{line: start, odd: "a line that goes on into a blank or comment line"})
			joined = ""
			continue
		case blank:
			continue
		case joined == "":
			start = i + 1
		}
		if more, ok := strings.CutSuffix(trimmed, "\\"); ok && !comment {
			joined += more + " "
			continue
		}
		out = append(out, pamLineWords{line: start, words: strings.FieldsFunc(joined+body, isPAMBlank)})
		joined = ""
	}
	if joined != "" {
		out = append(out, pamLineWords{line: start, odd: "a line that goes on past the end of its file"})
	}
	return out
}

func isPAMBlank(r rune) bool { return strings.ContainsRune(pamBlanks, r) }

var pamSimple = map[string]map[string]string{
	"required":   {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "bad"},
	"requisite":  {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "die"},
	"sufficient": {"success": "done", "new_authtok_reqd": "done", "default": "ignore"},
	"optional":   {"success": "ok", "new_authtok_reqd": "ok", "default": "ignore"},
}

// pamReturns are the return values that a `[...]` control may name, "default" among them, and pamActions its actions
// besides a jump, each spelled as Linux-PAM matches it, case included.
var (
	pamReturns = []string{
		"success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err",
		"cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired",
		"session_err", "cred_unavail", "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err",
		"authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again", "ignore", "abort",
		"authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete", "default",
	}
	pamActions = []string{"ignore", "ok", "done", "bad", "die", "reset"}
)

// pamControl is the control at the start of words, as actions by return value, and the words after it. A `[...]` pair
// that is not a value of [pamReturns] and an action of [pamActions] or a jump, or a blank around a `=`, is a control
// that can't be resolved. A value that the control does not name takes the action of its first default, or bad when it
// names none.
func pamControl(words []string) (map[string]string, []string, bool) {
	if len(words) == 0 {
		return nil, nil, false
	}
	if !strings.HasPrefix(words[0], "[") {
		actions, ok := pamSimple[strings.ToLower(words[0])]
		return actions, words[1:], ok
	}
	end := slices.IndexFunc(words, func(w string) bool { return strings.HasSuffix(w, "]") })
	if end < 0 {
		return nil, nil, false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(strings.Join(words[:end+1], " "), "["), "]")
	if strings.ContainsAny(inner, "[]") {
		return nil, nil, false
	}
	actions := map[string]string{}
	for _, pair := range strings.FieldsFunc(inner, isPAMBlank) {
		value, action, ok := strings.Cut(pair, "=")
		if !ok || !slices.Contains(pamReturns, value) || !slices.Contains(pamActions, action) && !pamJump(action) {
			return nil, nil, false
		}
		if _, set := actions[value]; value != "default" || !set {
			actions[value] = action
		}
	}
	actions["default"] = cmp.Or(actions["default"], "bad")
	return actions, words[end+1:], true
}

// pamJump is whether a is a jump of a `[...]` control: a count of lines in decimal digits and nothing else, which is not
// 0 and fits an int.
func pamJump(a string) bool {
	if a == "" || strings.Trim(a, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(a)
	return err == nil && n > 0
}

// passes is whether l's module passes the judgement of a stack of kind. In an account stack that is a module that judges
// an account by nothing of the connection, and in a session stack any module that does not read the connection.
func (l pamLine) passes(kind string) bool {
	if l.readsOrigin() {
		return false
	}
	return kind == pamSession || l.sub != nil || slices.Contains(pamPasses, l.module) ||
		slices.Contains([]string{"pam_deny", "pam_succeed_if", "pam_listfile"}, l.module)
}

// readsOrigin is whether l's module can judge a login by something of the connection: pam_access, pam_exec, a
// pam_succeed_if one of whose arguments names an item of [pamOriginItems], or a pam_listfile with no item, more than 1,
// or 1 of them.
func (l pamLine) readsOrigin() bool {
	switch l.module {
	case "pam_access", "pam_exec":
		return true
	case "pam_succeed_if":
		// The innetgr and notinnetgr qualifiers test the netgroup against PAM_RHOST themselves, whatever field they
		// follow.
		return slices.ContainsFunc(l.args, isOriginItem) || slices.ContainsFunc(l.args, func(a string) bool {
			return strings.EqualFold(a, "innetgr") || strings.EqualFold(a, "notinnetgr")
		})
	case "pam_listfile":
		var items []string
		for _, a := range l.args {
			if len(a) >= len("item=") && strings.EqualFold(a[:len("item=")], "item=") {
				items = append(items, a[len("item="):])
			}
		}
		return len(items) != 1 || isOriginItem(items[0])
	}
	return false
}

// badJump is the first line of s with an action that jumps past the end of s, which Linux-PAM answers with a failure of
// the whole stack. A jump to the end itself is not one.
func (s pamStack) badJump() (pamLine, bool) {
	for i, l := range s {
		for _, a := range l.actions {
			if n, err := strconv.Atoi(a); err == nil && i+1+n > len(s) {
				return l, true
			}
		}
	}
	return pamLine{}, false
}

type pamResult int

const (
	pamSuccess pamResult = iota
	pamIgnore
	pamFailure
)

// results are the answers that l's module can give the account: success for one of [pamPasses], except pam_unix when
// unix is false and pam_nologin, which answers PAM_IGNORE or PAM_SUCCESS. pam_deny fails, a pam_succeed_if or
// pam_listfile gives any of the 3 answers, and a substack each answer that a path through it ends in.
func (l pamLine) results(unix bool) []pamResult {
	switch {
	case l.sub != nil:
		var rs []pamResult
		fails, passes := l.sub.ends(unix)
		if len(fails) > 0 {
			rs = append(rs, pamFailure)
		}
		if passes {
			rs = append(rs, pamSuccess)
		}
		return rs
	case l.module == "pam_deny", l.module == "pam_unix" && !unix:
		return []pamResult{pamFailure}
	case l.module == "pam_nologin" && !slices.Contains(l.args, "successok"):
		return []pamResult{pamIgnore}
	case slices.Contains(pamPasses, l.module):
		return []pamResult{pamSuccess}
	}
	return []pamResult{pamSuccess, pamIgnore, pamFailure}
}

// actionsOf are the actions that l takes for a result: the action of the return value that it is, or for a failure the
// action of each return value other than success and ignore that l names, since a module's failure may be any of them,
// and each falls back on l's default.
func (l pamLine) actionsOf(r pamResult) []string {
	switch r {
	case pamSuccess:
		return []string{cmp.Or(l.actions["success"], l.actions["default"])}
	case pamIgnore:
		return []string{cmp.Or(l.actions["ignore"], l.actions["default"])}
	case pamFailure:
		as := []string{l.actions["default"]}
		for value, a := range l.actions {
			if value != "success" && value != "ignore" && !slices.Contains(as, a) {
				as = append(as, a)
			}
		}
		slices.Sort(as)
		return as
	}
	return nil
}

type impression int

const (
	pamUndecided impression = iota
	pamAdmits
	pamFailed
	pamRefuses
)

type pamState struct {
	at    int
	so    impression
	cause int
}

// ends are the verdicts at the end of every path through s, each with the line that made it a failure, or -1 for a path
// that no line admitted. A path ends in success only when a line admitted it and none refused it.
func (s pamStack) ends(unix bool) (fails []int, passes bool) {
	seen := map[pamState]bool{}
	todo := []pamState{{cause: -1}}
	for len(todo) > 0 {
		st := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[st] {
			continue
		}
		seen[st] = true
		if st.at >= len(s) {
			if st.so == pamAdmits {
				passes = true
			} else if !slices.Contains(fails, st.cause) {
				fails = append(fails, st.cause)
			}
			continue
		}
		l := s[st.at]
		for _, r := range l.results(unix) {
			for _, a := range l.actionsOf(r) {
				next, end := st.after(a, r, st.at)
				if end {
					next.at = len(s)
				}
				todo = append(todo, next)
			}
		}
	}
	return fails, passes
}

// after is st once line i takes action a for result r, and whether the action ends the stack. A failure that an ok or a
// done sets stays the stack's answer, as do a bad and a die, whatever later lines admit. An ok or a done of a
// PAM_IGNORE leaves the verdict as it is, and a bad or a die of one refuses.
func (st pamState) after(a string, r pamResult, i int) (pamState, bool) {
	st.at = i + 1
	switch a {
	case "ok", "done":
		switch {
		case r == pamIgnore || st.so == pamFailed || st.so == pamRefuses:
		case r == pamSuccess:
			st.so = pamAdmits
		default:
			st.so, st.cause = pamFailed, i
		}
		return st, a == "done" && st.so != pamRefuses
	case "bad", "die":
		if st.so != pamRefuses {
			st.so, st.cause = pamRefuses, i
		}
		return st, a == "die"
	case "reset":
		st.so, st.cause = pamUndecided, -1
	case "ignore":
	default:
		n, _ := strconv.Atoi(a)
		st.at += n
	}
	return st, false
}
