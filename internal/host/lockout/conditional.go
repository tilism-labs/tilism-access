package lockout

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// harmless are the lowercase keywords that a Match block may set for some connections only without changing whether a key
// login reaches a shell. Every other keyword counts as one that decides a key login, which leans to refusing.
var harmless = []string{
	"passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication", "permitemptypasswords",
	"gssapiauthentication", "kerberosauthentication", "hostbasedauthentication", "hostbasedacceptedalgorithms",
	"hostbasedusesnamefrompacketonly", "ignorerhosts",
	"x11forwarding", "x11displayoffset", "x11uselocalhost", "allowtcpforwarding", "allowagentforwarding",
	"allowstreamlocalforwarding", "disableforwarding", "gatewayports", "permitopen", "permitlisten", "permittunnel",
	"streamlocalbindmask", "streamlocalbindunlink",
	"banner", "loglevel", "clientaliveinterval", "clientalivecountmax", "ipqos", "rekeylimit", "acceptenv", "exposeauthinfo",
}

const (
	maxKeyword   = 64
	maxReadError = 160
)

// conditional are the reasons that sshd's configuration could turn a key login of a away from some connections, which
// `sshd -T` from 1 connection does not show: each line that is not harmless that a Match block sets for some connections
// only, and each file or line that could not be read.
func (c Checker) conditional(a account) []string {
	set, unread := c.Config.Conditionals("user", "group")
	var reasons []string
	for _, l := range set {
		if slices.Contains(harmless, l.Keyword) || l.Keyword == "permitrootlogin" && !a.root {
			continue
		}
		reasons = append(reasons, "a Match block that depends on the connection sets "+names.Plain(l.Keyword, maxKeyword)+" ("+l.Site.String()+")")
	}
	for _, u := range unread {
		reasons = append(reasons, "sshd's configuration can't be read at "+u.Site.String()+": "+names.Plain(u.Err.Error(), maxReadError))
	}
	return reasons
}
