package names

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	RootAccount = "root"
	// BSDRootAccount is toor, which is uid 0 on the BSDs, so a login as it is a login as root.
	BSDRootAccount = "toor"
)

// TilismRootAccount is the root account that tilism makes on a host whose sshd refuses root's key logins, which the
// host's policy entry then names as its root_account.
const TilismRootAccount = "tlmaccess-root"

// ProbeAccount is the account that the login probe logs in as. It has no home, a password field that nobody can match and
// a no-login shell, and no document may name it.
const (
	ProbeAccount = "tlmaccess-probe"
	ProbeHome    = "/nonexistent"
)

// reservedNames are the names that no document may use for an account, a group, a role, an agent or a principal's
// account, including system accounts whose primary group is root's, which would hand a role on them the files that group
// owns. "root" is not here, since an account may be named root.
var reservedNames = []string{BSDRootAccount, ProbeAccount, "tilism-access", "_tilism-access", "sync", "shutdown", "halt", "operator"}

// Reserved reports whether name is one that no document may give an account.
func Reserved(name string) bool { return slices.Contains(reservedNames, name) }

// routineCA is what a bounded line names for the routine CA, so no delegation may have it as its ID.
const routineCA = "routine"

// ValidDelegationID is the grammar of a delegation's ID wherever one is named: [a-z][a-z0-9_-]{0,31}.
func ValidDelegationID(s string) bool {
	return ValidAccount(s) && s[0] != '_'
}

// ValidDelegation reports whether s may be the ID of a delegation in a document, which is [ValidDelegationID] and not the
// name of the routine CA.
func ValidDelegation(s string) bool {
	return ValidDelegationID(s) && s != routineCA
}

// Seed is an account that reaches root by what it is, with the reason, such as the root account of a host.
type Seed struct{ Account, Reason string }

type Role struct {
	Name, Account string
	Sudo          bool
	RunsAs        []string
}

// RootReaching returns the accounts that reach root, each with the reason: root, toor, the seeds, the account of a role
// with sudo, and the account of a role that runs commands as an account that reaches root, however many steps that takes.
func RootReaching(seeds []Seed, roles []Role) map[string]string {
	why := map[string]string{RootAccount: "it is root", BSDRootAccount: "it is uid 0 on the BSDs"}
	queue := []string{RootAccount, BSDRootAccount}
	reach := func(account, reason string) {
		if _, done := why[account]; !done {
			why[account] = reason
			queue = append(queue, account)
		}
	}
	for _, s := range seeds {
		reach(s.Account, s.Reason)
	}
	type edge struct{ account, role string }
	runsAs := map[string][]edge{}
	for _, r := range roles {
		if r.Sudo {
			reach(r.Account, "role "+canon.Quote([]byte(r.Name))+" has sudo")
		}
		for _, u := range r.RunsAs {
			runsAs[u] = append(runsAs[u], edge{r.Account, r.Name})
		}
	}
	for len(queue) > 0 {
		target := queue[0]
		queue = queue[1:]
		for _, e := range runsAs[target] {
			reach(e.account, "role "+canon.Quote([]byte(e.role))+" runs commands as "+canon.Quote([]byte(target))+", which reaches root")
		}
	}
	return why
}
