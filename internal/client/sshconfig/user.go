package sshconfig

import (
	"fmt"
	"slices"
	"strings"
)

func accountsByHost(logins []string) map[string][]string {
	by := map[string][]string{}
	for _, login := range logins {
		account, server, _ := strings.Cut(login, "@")
		by[server] = append(by[server], account)
	}
	for server := range by {
		slices.Sort(by[server])
	}
	return by
}

// loginUser is the User of the block of the host name, and the note for the owner when the block has none. sshd refuses
// any user that is not one of the owner's accounts on the host, so the block never names one that no grant gives, and
// never the root account, because `ssh NAME` must not be a root login.
func loginUser(name string, at target, accounts []string, root *rootBlock) (user, note string) {
	if !at.ph.RootLogsIn() && slices.Contains(accounts, at.ph.RootAccount) {
		accounts = slices.DeleteFunc(slices.Clone(accounts), func(a string) bool { return a == at.ph.RootAccount })
		if len(accounts) == 0 {
			if root == nil {
				return "", ""
			}
			return "", fmt.Sprintf("%s: your access there is the root account, so use ssh %s.", name, root.alias)
		}
	}
	switch {
	case len(accounts) == 0, slices.Contains(accounts, at.user):
		return at.user, ""
	case len(accounts) == 1:
		return accounts[0], ""
	}
	return "", fmt.Sprintf("%s: your access covers %s there, so ssh %s needs a user, such as ssh %s@%s.", name, joinAnd(accounts), name, accounts[0], name)
}

func joinAnd(words []string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}
