package accounts

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
)

// loginKeyword is an sshd option that can let somebody other than apply log in as an account.
type loginKeyword struct {
	name string
	// off is the value that gives no way in. It is "" for the key files, whose list is judged by the files it names.
	off string
}

// loginKeywords are the options that `sshd -T` is read for and that a Match block may not set, lowercase as sshd compares them. This
// list is their one owner.
var loginKeywords = []loginKeyword{
	{"authorizedkeysfile", ""},
	{"authorizedkeyscommand", "none"},
	{"authorizedprincipalsfile", "none"},
	{"authorizedprincipalscommand", "none"},
	{"trustedusercakeys", "none"},
	{"gssapiauthentication", "no"},
	{"kerberosauthentication", "no"},
	{"hostbasedauthentication", "no"},
}

func loginKeywordNamed(keyword string) (loginKeyword, bool) {
	i := slices.IndexFunc(loginKeywords, func(k loginKeyword) bool { return k.name == keyword })
	if i < 0 {
		return loginKeyword{}, false
	}
	return loginKeywords[i], true
}

func isLoginKeyword(keyword string) bool {
	_, ok := loginKeywordNamed(keyword)
	return ok
}

// matchWayIn is the first Match block that sets one of loginKeywords to a value that is not off and is keyed on more
// than the user, or "" when there is none, since `sshd -T -C` judges 1 connection and cannot show such a block. Whatever
// cannot be read is an error, since what cannot be read is not known to be harmless.
func (e Env) matchWayIn() (string, error) {
	budget := sshdconf.MaxFiles
	r := sshdconf.Reader{FS: e.Host, Main: e.Platform.Profile().SSHDConfig}
	return e.scanSSHD(r, r.Main, 0, false, &budget)
}

// scanSSHD reads file for matchWayIn. inMatch is whether file is included from inside a Match block not keyed on the
// user alone, and a Match block ends with its file, because sshd restores the state it had before an Include.
func (e Env) scanSSHD(r sshdconf.Reader, file string, depth int, inMatch bool, budget *int) (string, error) {
	lines, err := r.Read(file, depth, budget)
	if err != nil {
		return "", fmt.Errorf("sshd configuration: %w", err)
	}
	for _, line := range lines {
		keyword, args, err := sshdconf.Directive(line)
		if err != nil {
			return "", fmt.Errorf("sshd configuration: %q: %w", file, err)
		}
		switch {
		case keyword == "match":
			inMatch = !keyedOnTheUser(args)
		case keyword == "include":
			found, err := e.scanIncludes(r, file, args, depth, inMatch, budget)
			if err != nil || found != "" {
				return found, err
			}
		case inMatch:
			if k, ok := loginKeywordNamed(keyword); ok && !e.off(k, args) {
				return fmt.Sprintf("a Match block in %q sets %s", file, keyword), nil
			}
		}
	}
	return "", nil
}

// scanIncludes reads the files that an Include line names. A pattern that matches nothing is no file.
func (e Env) scanIncludes(r sshdconf.Reader, from, args string, depth int, inMatch bool, budget *int) (string, error) {
	files, _, err := r.Include(args, budget)
	if err != nil {
		return "", fmt.Errorf("sshd configuration: Include in %q: %w", from, err)
	}
	for _, f := range files {
		if found, err := e.scanSSHD(r, f, depth+1, inMatch, budget); err != nil || found != "" {
			return found, err
		}
	}
	return "", nil
}

// keyedOnTheUser is whether every criterion of a Match line is User or all, which `sshd -T -C user=<name>` judges for the
// account itself. Any other criterion is not.
func keyedOnTheUser(args string) bool {
	f := strings.Fields(args)
	for i := 0; i < len(f); {
		switch strings.ToLower(f[i]) {
		case "all":
			i++
		case "user":
			if i+1 >= len(f) {
				return false
			}
			i += 2
		default:
			return false
		}
	}
	return len(f) > 0
}
