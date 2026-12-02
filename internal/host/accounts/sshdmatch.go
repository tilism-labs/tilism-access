package accounts

import (
	"errors"
	"fmt"
	"slices"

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

// matchWayIn is the first Match block that sets one of loginKeywords to a value that is not off and is keyed on more than
// the user, or "" when there is none, since `sshd -T -C` judges 1 connection and cannot show such a block. Whatever cannot
// be read is an error, since what cannot be read is not known to be harmless.
func (e Env) matchWayIn() (string, error) {
	r := sshdconf.Reader{FS: e.Host, Main: e.Platform.Profile().SSHDConfig}
	set, unread := r.Conditionals("user")
	var failures []error
	for _, u := range unread {
		failures = append(failures, fmt.Errorf("sshd configuration: %s: %w", u.Site, u.Err))
	}
	for _, c := range set {
		if k, ok := loginKeywordNamed(c.Keyword); ok && !e.off(k, c.Args) {
			return fmt.Sprintf("a Match block in %q sets %s", c.Site.File, c.Keyword), errors.Join(failures...)
		}
	}
	return "", errors.Join(failures...)
}
