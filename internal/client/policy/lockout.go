package policy

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// warnLockout warns when the owner's logins ([policydoc.OwnerLogins]) lack the account that tilism logs in as on the host,
// because the ssh login of `host push` is then refused and the owner can't deliver the next document to the host.
func (c *grantsCompiler) warnLockout(server string, h policydoc.Host) {
	user, ok := policydoc.TargetUser(h.Target)
	if !ok {
		return
	}
	if _, held := slices.BinarySearch(c.logins, user+"@"+server); held {
		return
	}
	c.warn(canon.PathField(canon.PathKey("hosts", server), "target"),
		"no grant of the owner gives the account %s on host %s, so the owner's ssh login there is refused and Tilism Access can't push to it", quote(user), quote(server))
}
