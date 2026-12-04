package ownerchange

import (
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// SessionEnd is what the detail of an ACTIVITY_KIND_SESSION_ENDED row says of the session that ended another console
// session: ByKey is the SHA256 fingerprint of the admin key that made the ending session, and BySession is its public
// ID. Each is the coordination service's word.
type SessionEnd struct {
	ByKey     string
	BySession string
}

const sessionEndSep = ", session "

// SessionEndOf reads the detail of a session end row: `by ` and the fingerprint, then [sessionEndSep] and the ending
// session's public ID of 32 lower-case hex digits. Any other detail is false, and the caller refuses the page.
func SessionEndOf(detail string) (SessionEnd, bool) {
	key := deniedBy(detail)
	if key == "" {
		return SessionEnd{}, false
	}
	id, ok := strings.CutPrefix(detail[len("by ")+len(key):], sessionEndSep)
	if !ok || !names.ValidHex16(id) {
		return SessionEnd{}, false
	}
	return SessionEnd{ByKey: key, BySession: id}, true
}
