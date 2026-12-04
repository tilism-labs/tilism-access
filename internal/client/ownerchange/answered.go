package ownerchange

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	EndApproved = "approved"
	EndDenied   = "denied"
	EndExpired  = "expired"
)

const actorConsole = "console"

func ActivityKinds() []ownerv1.ActivityKind {
	return []ownerv1.ActivityKind{ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, ownerv1.ActivityKind_ACTIVITY_KIND_POLICY_PUBLISHED}
}

// Head is the verified head that [Answer] decides an end under. PublishedAt is the zero time when the service's page
// holds no row of its publish.
type Head struct {
	Doc         policydoc.Doc
	PublishedAt time.Time
	Signer      string
}

// HeadOf is head, which this device verified, as [Answer] reads it. PublishedAt is the oldest ACTIVITY_KIND_POLICY_PUBLISHED
// row naming head's version, because adding a signer writes the kind again, and Signer is the label of head's first admin key
// whose signature head carries.
func HeadOf(events []*ownerv1.ActivityEvent, head policydoc.Parsed) Head {
	d := head.Doc()
	out := Head{Doc: d}
	subject := fmt.Sprintf("policy v%d", d.Version)
	for _, e := range events {
		if e.GetKind() == ownerv1.ActivityKind_ACTIVITY_KIND_POLICY_PUBLISHED && e.GetSubject() == subject {
			out.PublishedAt = unix(e.GetAt())
		}
	}
	signed := head.Keys()
	for _, k := range d.AdminKeys.All() {
		key, err := names.KeyLine(k.Key)
		if err == nil && slices.ContainsFunc(signed, func(s ssh.PublicKey) bool { return bytes.Equal(s.Marshal(), key.Marshal()) }) {
			out.Signer = k.Label
			break
		}
	}
	return out
}

// Ended is how 1 owner change ended. Device is the label of the owner device that approved or denied it, and "" for the
// Console, for an expiry and for a denial whose key the head has no label for.
type Ended struct {
	End        string
	At         time.Time
	Device     string
	Console    bool
	SessionKey string
}

// Answer is how s's change ended, and false while it has no end yet. Its sources go in order: the service's
// OWNER_CHANGE_DENIED row ([denied]), which wins whatever head holds, then head when it holds the change ([approved]), then
// the clock ([expired]). The times of an approval and a denial are held to the span from the ask to now, because a row's time
// is the service's word.
func Answer(s Seen, events []*ownerv1.ActivityEvent, head Head, now time.Time) (Ended, bool) {
	c := s.Change
	if e, ok := denial(events, c.ID, head.Doc); ok {
		e.At = within(e.At, c.AskedAt, now)
		return e, true
	}
	if c.HeldBy(head.Doc) {
		at := head.PublishedAt
		if at.IsZero() {
			at = s.HeldAt
		}
		return Ended{End: EndApproved, At: within(at, c.AskedAt, now), Device: head.Signer}, true
	}
	if now.After(c.ExpiresAt()) {
		return Ended{End: EndExpired, At: c.ExpiresAt()}, true
	}
	return Ended{}, false
}

func within(at, first, last time.Time) time.Time {
	if at.Before(first) {
		at = first
	}
	if at.After(last) {
		at = last
	}
	return at
}

// denial is the end that the oldest OWNER_CHANGE_DENIED row of the change id among events gives, read under d, and false for
// none. The oldest row is the one that took, because a denial of a denied change writes no row.
func denial(events []*ownerv1.ActivityEvent, id string, d policydoc.Doc) (Ended, bool) {
	var row *ownerv1.ActivityEvent
	for _, e := range events {
		if e.GetKind() == ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED && e.GetSubject() == id {
			row = e
		}
	}
	if row == nil {
		return Ended{}, false
	}
	key := deniedBy(row.GetDetail())
	if row.GetActor() == actorConsole {
		return Ended{End: EndDenied, At: unix(row.GetAt()), Console: true, SessionKey: key}, true
	}
	return Ended{End: EndDenied, At: unix(row.GetAt()), Device: LabelOf(d, key)}, true
}

// deniedBy is the key fingerprint of a denial row's detail, the [names.FingerprintLen] bytes after a leading `by `. A
// detail that is shorter or does not start that way gives "", because the row is the service's word.
func deniedBy(detail string) string {
	rest, ok := strings.CutPrefix(detail, "by ")
	if !ok || len(rest) < names.FingerprintLen || !names.ValidFingerprint(rest[:names.FingerprintLen]) {
		return ""
	}
	return rest[:names.FingerprintLen]
}

// SignIn is what the detail of an ACTIVITY_KIND_SESSION_STARTED row says of the sign-in that opened a console session.
// Method is `apple`, `github`, `google` or `passkey`, and each field is the coordination service's word.
type SignIn struct {
	Method   string
	Identity string
	MethodID string
}

const signInIDSep = ", method "

// SignInOf reads a sign-in row's detail: the method, then 1 space and the display identity when the row has one, then
// [signInIDSep] and the method's ID of 32 lower-case hex digits. The ID is what follows the last [signInIDSep], because a
// passkey's label may hold a comma and those words.
func SignInOf(detail string) (SignIn, bool) {
	i := strings.LastIndex(detail, signInIDSep)
	if i < 0 {
		return SignIn{}, false
	}
	id := detail[i+len(signInIDSep):]
	method, identity, spaced := strings.Cut(detail[:i], " ")
	if !names.ValidHex16(id) || !names.ValidMethod(method) || spaced && !validIdentity(method, identity) {
		return SignIn{}, false
	}
	return SignIn{Method: method, Identity: identity, MethodID: id}, true
}

func validIdentity(method, s string) bool {
	switch method {
	case names.MethodApple, names.MethodGoogle:
		return names.ValidEmail(s)
	case names.MethodGitHub:
		login, ok := strings.CutPrefix(s, "@")
		return ok && names.ValidGitHubLogin(login)
	default:
		return s != "" && names.Printable(s)
	}
}

// LabelOf is the label of the device whose admin key or read key in d has the fingerprint fp, and "" for none. It
// compares by fingerprint and not by encoding, because a denial row names the key by its fingerprint alone.
func LabelOf(d policydoc.Doc, fp string) string {
	if fp == "" {
		return ""
	}
	for _, k := range d.AdminKeys.All() {
		if fingerprint(k.Key) == fp {
			return k.Label
		}
	}
	for _, k := range d.ReadKeys.All() {
		if fingerprint(k.Key) == fp {
			return k.Device
		}
	}
	return ""
}

func fingerprint(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// unix is the time of an event's at. The wire holds it to 2^53-1 seconds, far past what the document can spell, so
// [Answer] holds it to the read's time before it reaches the document.
func unix(at uint64) time.Time {
	return time.Unix(int64(at), 0).UTC() //nolint:gosec // G115: the wire's check bounds at to 2^53-1
}
