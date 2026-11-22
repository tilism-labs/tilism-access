package rootreach

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

func splitRunAs(l string) (users, groups []string, isRule bool) {
	spec, _, ok := strings.Cut(strings.TrimPrefix(l, "("), ")")
	if !strings.HasPrefix(l, "(") || !ok {
		return nil, nil, false
	}
	u, g, _ := strings.Cut(spec, ":")
	return commaList(u), commaList(g), true
}

func commaList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ruleCommands are the commands of a `sudo -l` rule line, with the tags and the CWD=/ of tilism's drop-in removed. Any
// other option stays, so that a rule with one is not the role's grant.
func ruleCommands(l string) []string {
	_, rest, _ := strings.Cut(l, ")")
	var out []string
	for _, c := range strings.Split(rest, ", ") {
		if c = untagged(strings.TrimSpace(c)); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func untagged(c string) string {
	for {
		tag, tail, found := strings.Cut(c, " ")
		if !found || tag != "CWD=/" && (!strings.HasSuffix(tag, ":") || strings.ToUpper(tag) != tag) {
			return c
		}
		c = strings.TrimSpace(tail)
	}
}

// sudoText turns the outcome of `sudo -n -l -U <user>` into the text why reads. A missing sudo, or exit 1 with sudo's
// words for an account that has none, is no rules. Any other exit, a timeout, output that is not sudo's own, and
// anything on stderr are an error, so that the caller fails closed.
func sudoText(out, stderr []byte, err error) (string, error) {
	if errors.Is(err, runner.ErrNotInstalled) {
		return "", nil
	}
	text := string(out)
	none := strings.Contains(text, "not allowed to run sudo") || strings.Contains(text, "may not run sudo")
	listed := strings.Contains(text, "may run the following commands")
	code, exited := runner.ExitCode(err)
	switch {
	case len(stderr) > 0:
		return "", fmt.Errorf("sudo -l: it wrote to stderr: %s", canon.Quote(stderr))
	case err != nil && (!exited || code != 1 || !none):
		return "", fmt.Errorf("sudo -l: %w: %s", err, canon.Quote(out))
	case !none && !listed:
		return "", fmt.Errorf("sudo -l: unrecognised output %s", canon.Quote(out))
	}
	return unwrap(text), nil
}

// unwrap joins what sudo -l wrapped back onto the line it continues, so that a command cut across 2 lines is read whole.
func unwrap(t string) string {
	var out []string
	start := -1
	for _, l := range lines(t) {
		trimmed := strings.TrimLeft(l, " \t")
		indent := len(l) - len(trimmed)
		switch {
		case trimmed == "":
			start = -1
			out = append(out, l)
		case start > 0 && indent > start && len(out) > 0:
			out[len(out)-1] = strings.TrimRight(out[len(out)-1], " ") + " " + strings.TrimRight(trimmed, " ")
		default:
			start = -1
			if indent > 0 {
				start = indent
			}
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
