package cmdtab

import (
	"net"
	"regexp"
	"strings"
)

// LocalNetworkHint is the line to print when a dial to a private address fails with "no route to host" on macOS outside a
// terminal session, and "" otherwise. It is a fixed sentence that never repeats text from the error, so a network attacker who
// causes the failure gets that sentence and nothing else.
func LocalNetworkHint(goos, errText string, terminal bool) string {
	if goos != "darwin" || terminal || !strings.Contains(errText, "no route to host") {
		return ""
	}
	for _, m := range dialAddr.FindAllStringSubmatch(errText, -1) {
		if ip := net.ParseIP(m[1] + m[2]); ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			return "macOS may be blocking local network access for Tilism Access over SSH. Run tlmaccess once from Terminal on this Mac, or run it in the foreground, then try again."
		}
	}
	return ""
}

var dialAddr = regexp.MustCompile(`dial tcp (?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):[0-9]+`)
