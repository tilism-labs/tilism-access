package names

import (
	"encoding/base64"
	"strings"
)

const (
	maxEmail           = 254
	maxSubject         = 255
	maxGitHubLogin     = 39
	maxGitHubID        = 20
	maxCredentialBytes = 1023
	MaxPasskeyLabel    = 64
)

const (
	MethodApple   = "apple"
	MethodGitHub  = "github"
	MethodGoogle  = "google"
	MethodPasskey = "passkey"
)

// Display is the attribute that a listing of sign-in methods shows for a method, in place of any other.
type Display uint8

const (
	DisplayNone Display = iota
	DisplayEmail
	DisplayLogin
	DisplayLabel
)

// DisplayOf is the attribute that a method of the given kind shows: the email for apple and google, the login for github
// and the label for passkey. Every check of a display field calls it, so a kind never takes the attribute of another in
// 1 check and not in the next.
func DisplayOf(method string) Display {
	switch method {
	case MethodApple, MethodGoogle:
		return DisplayEmail
	case MethodGitHub:
		return DisplayLogin
	case MethodPasskey:
		return DisplayLabel
	default:
		return DisplayNone
	}
}

func ValidMethod(s string) bool {
	return s == MethodApple || s == MethodGitHub || s == MethodGoogle || s == MethodPasskey
}

// ValidEmail reports whether s is an email: 3 to 254 bytes of printable ASCII from 0x21 to 0x7E other than a quote and
// a backslash, with exactly 1 @ that is neither the first nor the last byte. An address outside it is left out, never
// written another way.
func ValidEmail(s string) bool {
	if len(s) < 3 || len(s) > maxEmail || !visible(s) {
		return false
	}
	at := strings.IndexByte(s, '@')
	return at > 0 && at < len(s)-1 && strings.Count(s, "@") == 1
}

// ValidGitHubLogin reports whether s is 1 to 39 ASCII letters, digits and hyphens.
func ValidGitHubLogin(s string) bool {
	if len(s) < 1 || len(s) > maxGitHubLogin {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ValidSubject reports whether s is the stable subject of the provider method: for Google and Apple 1 to 255 bytes of
// printable ASCII from 0x21 to 0x7E other than a quote and a backslash, and for GitHub the decimal user ID, 1 to 20
// digits with no leading zero. A passkey or an unknown method has no subject.
func ValidSubject(method, s string) bool {
	switch method {
	case MethodApple, MethodGoogle:
		return len(s) >= 1 && len(s) <= maxSubject && visible(s)
	case MethodGitHub:
		return githubID(s)
	default:
		return false
	}
}

// ValidCredentialID reports whether s is a passkey's credential ID: the unpadded URL-safe base64 of 1 to 1,023 bytes in
// its 1 spelling. A string longer than 1,364 characters is refused before it is decoded.
func ValidCredentialID(s string) bool {
	if len(s) < 2 || len(s) > base64.RawURLEncoding.EncodedLen(maxCredentialBytes) {
		return false
	}
	e := base64.RawURLEncoding
	b, err := e.DecodeString(s)
	return err == nil && len(b) >= 1 && e.EncodeToString(b) == s
}

// ValidPasskeyLabel reports whether s is the name that a coordinator gives a passkey: 1 to [MaxPasskeyLabel] bytes of
// printable ASCII.
func ValidPasskeyLabel(s string) bool { return Text(s, 1, MaxPasskeyLabel) }

// githubID reports whether s is 1 to 20 decimal digits with no leading zero, which is the grammar's own bound and not
// that of a 64-bit integer.
func githubID(s string) bool {
	if len(s) < 1 || len(s) > maxGitHubID || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// visible reports whether s is printable ASCII from 0x21 to 0x7E other than a quote and a backslash, which JSON writes
// with no escape.
func visible(s string) bool {
	for i := range len(s) {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
