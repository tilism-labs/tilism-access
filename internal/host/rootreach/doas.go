package rootreach

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// doasRules are the permit lines of every doas.conf that the host has, resolved by id as doas resolves them. A numeric
// target that names no account the host lists counts as root, since no account could be judged for it.
func (e Env) doasRules(ctx context.Context, h *hostState) []doasRule {
	var rules []doasRule
	for _, p := range e.Sources.Doas {
		text, _ := h.text(p)
		for _, words := range doasLines(text) {
			identity, target, ok := permit(words)
			if !ok {
				continue
			}
			r := doasRule{line: strings.Join(words, " ")}
			db, key := "passwd", identity
			if group, isGroup := strings.CutPrefix(identity, ":"); isGroup {
				db, key = "group", group
			}
			id, found, err := e.id(ctx, db, key)
			if db == "group" {
				r.gid = id
			} else {
				r.uid = id
			}
			uid, targetFound, targetErr := e.id(ctx, "passwd", target)
			_, numeric := strconv.Atoi(target)
			switch {
			case err != nil || targetErr != nil:
				h.unread(p, errors.Join(err, targetErr))
				return nil
			case !found || !targetFound:
				continue
			case uid == "0":
			case numeric == nil:
				for name, n := range h.uids {
					if strconv.Itoa(n) == uid {
						r.as = append(r.as, name)
					}
				}
				slices.Sort(r.as)
			default:
				r.as = []string{target}
			}
			rules = append(rules, r)
		}
	}
	return rules
}

func (e Env) id(ctx context.Context, db, name string) (id string, found bool, err error) {
	if n, err := strconv.Atoi(name); err == nil && n >= 0 {
		return strconv.Itoa(n), true, nil
	}
	entry, found, err := e.nss().Getent(ctx, db, name)
	if err != nil || !found {
		return "", false, err
	}
	if db == "group" {
		id, err = nss.GroupGID(entry)
		return id, err == nil, err
	}
	uid, _, err := nss.ParsePasswd(entry, name)
	return strconv.Itoa(uid), err == nil, err
}

// doasRule is a permit line of doas.conf, with its identity and target resolved as doas compares them. A deny line is
// not kept, so the rules can only say more than doas does.
type doasRule struct {
	line     string
	uid, gid string
	as       []string
}

func (r doasRule) matches(f facts) bool {
	return (r.uid != "" && r.uid == f.UID) || (r.gid != "" && slices.Contains(f.GIDs, r.gid))
}

func doasWhy(f facts) string {
	for _, r := range f.Doas {
		if len(r.as) == 0 && r.matches(f) {
			return "doas lets it run as root by " + canon.Quote([]byte(r.line))
		}
	}
	return ""
}

func doasEdges(user string, f facts) []names.Role {
	var edges []names.Role
	for _, r := range f.Doas {
		if len(r.as) > 0 && r.matches(f) {
			edges = append(edges, names.Role{Name: "doas.conf", Account: user, RunsAs: r.as})
		}
	}
	return edges
}

var doasOptions = []string{"nopass", "nolog", "persist", "keepenv"}

// permit reads a permit line's identity and target, which is "root" when the line names none. ok is false for any other
// line.
func permit(words []string) (identity, target string, ok bool) {
	if len(words) < 2 || words[0] != "permit" {
		return "", "", false
	}
	i := 1
	for i < len(words) {
		if words[i] == "setenv" {
			for i < len(words) && words[i] != "}" {
				i++
			}
		} else if !slices.Contains(doasOptions, words[i]) {
			break
		}
		i++
	}
	if i >= len(words) {
		return "", "", false
	}
	target = "root"
	if i+2 < len(words) && words[i+1] == "as" {
		target = words[i+2]
	}
	return words[i], target, true
}

// doasLines splits doas.conf into the words of each line as OpenDoas's lexer does: a backslash escapes the character
// after it, in quotes too, and an escaped newline joins the next line to this one.
func doasLines(text string) [][]string {
	var out [][]string
	var words []string
	var word strings.Builder
	inWord, quoted, escaped, comment := false, false, false, false
	end := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord = false
		}
	}
	for _, c := range text {
		switch {
		case escaped:
			escaped = false
			if c != '\n' {
				word.WriteRune(c)
				inWord = true
			}
		case c == '\n':
			end()
			out = append(out, words)
			words, quoted, comment = nil, false, false
		case comment:
		case c == '\\':
			escaped = true
		case quoted && c == '"':
			quoted = false
		case quoted:
			word.WriteRune(c)
		case c == '"':
			quoted, inWord = true, true
		case c == '#':
			end()
			comment = true
		case c == '{' || c == '}':
			end()
			words = append(words, string(c))
		case c == ' ' || c == '\t':
			end()
		default:
			word.WriteRune(c)
			inWord = true
		}
	}
	end()
	return append(out, words)
}
