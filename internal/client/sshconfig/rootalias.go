package sshconfig

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// rootAliasPrefix starts the ssh name of the owner's root login on a host: `ssh root.db1` logs in as db1's root account.
const rootAliasPrefix = "root."

// RootAlias is the ssh name of the owner's root login on the host called name, which the policy describes as h, and the account
// that the login is as. ok is true only on a host with a root_account where the owner has a login as that account, and logins
// is the sorted [policydoc.OwnerLogins] of the head.
func RootAlias(h policydoc.Host, name string, logins []string) (alias, account string, ok bool) {
	if h.RootLogsIn() {
		return "", "", false
	}
	if _, held := slices.BinarySearch(logins, h.RootAccount+"@"+name); !held {
		return "", "", false
	}
	return rootAliasPrefix + name, h.RootAccount, true
}

type rootBlock struct{ alias, account string }

// rootBlockOf is the root block that the host name gets, or nil, and the skipped entry when the owner has the login but the
// alias can't be written. An alias that `ensure` would not take or that a host of the policy answers to is skipped, and the
// host's own block stays.
func rootBlockOf(name string, ph policydoc.Host, logins []string, taken map[string]string) (*rootBlock, *Skipped) {
	alias, account, ok := RootAlias(ph, name, logins)
	if !ok {
		return nil, nil
	}
	switch other, clash := taken[alias]; {
	case clash:
		return nil, &Skipped{Name: alias, Reason: fmt.Sprintf("the root login of %s would be called %s, which is a name of the host %s", name, alias, other)}
	case !hosts.ValidSSHHost(alias):
		return nil, &Skipped{Name: alias, Reason: fmt.Sprintf("the root login of %s would be called %s, which is not a host name that ensure takes", name, alias)}
	}
	return &rootBlock{alias: alias, account: account}, nil
}

// patternsTaken maps every key, name and address that a host of head answers to ([hosts.CertNames]) to the first host that does,
// in the head's order.
func patternsTaken(head policydoc.Doc) map[string]string {
	taken := map[string]string{}
	for e := range head.Hosts.All() {
		_, patterns := hosts.CertNames(e.Name, e.Value)
		for _, p := range patterns {
			if _, ok := taken[p]; !ok {
				taken[p] = e.Name
			}
		}
	}
	return taken
}
