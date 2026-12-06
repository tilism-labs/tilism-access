// Package names holds the grammars of the names and key lines that signed documents carry. Each refuses a control
// character, since the name is later written into a file that sshd or sudo reads line by line.
package names

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// OperatorCustomer is the only value of routine_ca_operator that is written. It says the owner holds the private half
// of the routine CA, and absence says the vendor does.
const OperatorCustomer = "customer"

// HostedCAHost is the reserved name of the ca_host that names the vendor's hosted CA. No host of a policy takes it, so
// the name never means a server of the document.
const HostedCAHost = "tlmaccess-hosted-ca"

// ValidHost reports whether s is a host name: dot-separated labels of letters, digits and hyphens, none empty or
// starting or ending in a hyphen, at most 63 bytes each and 64 in all. The last label is not a [NumericLabel], so no
// spelling of an IP address passes.
func ValidHost(s string) bool {
	if len(s) > 64 {
		return false
	}
	for label, rest, more := strings.Cut(s, "."); ; label, rest, more = strings.Cut(rest, ".") {
		if !validLabel(label) {
			return false
		}
		if !more {
			return !NumericLabel(label)
		}
	}
}

// NumericLabel reports whether label, as the last label of a name, lets a resolver read the name as an IPv4 address: it
// is all digits or starts with 0x or 0X. An empty label counts as numeric, so a caller that has not checked the label
// first still refuses.
func NumericLabel(label string) bool {
	if len(label) >= 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X') {
		return true
	}
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// ValidLowerHost reports whether s is a [ValidHost] with no upper-case letter. A document that names a host as a
// principal holds it to this, so that no 2 spellings of 1 server reach a reader.
func ValidLowerHost(s string) bool { return ValidHost(s) && s == strings.ToLower(s) }

func validLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

// ValidTenant reports whether s is a tenant ID: 36 bytes of lower-case hex digits with a hyphen at the byte offsets 8,
// 13, 18 and 23, the version and the variant unchecked. It is the 1 spelling, so that no 2 spellings of 1 tenant reach a
// reader.
func ValidTenant(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c < '0' || c > '9') && (c < 'a' || c > 'f'):
			return false
		}
	}
	return true
}

// AccountName is how a run shows an account: the first 8 lower-case hexadecimal digits of its tenant ID. It is "" for a
// tenant that [ValidTenant] refuses, so that no other string is ever shown as an account.
func AccountName(tenant string) string {
	if !ValidTenant(tenant) {
		return ""
	}
	return tenant[:8]
}

// ValidAccount is the grammar of an account, group, role or agent name: [a-z_][a-z0-9_-]{0,31}.
func ValidAccount(s string) bool {
	if s == "" || len(s) > 32 || (s[0] != '_' && (s[0] < 'a' || s[0] > 'z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// ValidLocal is the account part of a principal: [a-z_][a-z0-9_+-]{0,40}.
func ValidLocal(s string) bool {
	if s == "" || len(s) > 41 || (s[0] != '_' && (s[0] < 'a' || s[0] > 'z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '+', c == '-':
		default:
			return false
		}
	}
	return true
}

// SplitPrincipal splits account@host and reports whether both halves are in their grammar, the host half being a
// [ValidLowerHost]. The caller holds the returned account half to [Reserved].
func SplitPrincipal(s string) (local string, ok bool) {
	local, host, _ := strings.Cut(s, "@")
	return local, ValidLocal(local) && ValidLowerHost(host)
}

// ValidPrincipal reports whether s is account@host with an account that is not [Reserved].
func ValidPrincipal(s string) bool {
	local, ok := SplitPrincipal(s)
	return ok && !Reserved(local)
}

const (
	ScopeTenant       = "tenant"
	ScopeServerPrefix = "server:"
)

// ValidScope reports whether s is [ScopeTenant] or [ScopeServerPrefix] and a [ValidLowerHost].
func ValidScope(s string) bool {
	name, ok := strings.CutPrefix(s, ScopeServerPrefix)
	return s == ScopeTenant || ok && ValidLowerHost(name)
}

// ValidLineCommand is the grammar of the command that a bounded line forces: printable ASCII with no quote or backslash,
// since sshd reads the command inside quotes. It may be empty.
func ValidLineCommand(s string) bool {
	return Printable(s) && !strings.ContainsAny(s, "\"\\")
}

// ValidLineFrom is the grammar of the addresses a bounded line accepts a login from, which sshd reads inside quotes: 1 to
// 200 hex digits, dots, colons, slashes and commas.
func ValidLineFrom(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F', c == '.', c == ':', c == '/', c == ',':
		default:
			return false
		}
	}
	return true
}

const MaxCertID = 128

// ValidCertID is the grammar of a certificate ID in an entry: 1 to [MaxCertID] printable ASCII characters with no space
// and no `#`. The KRL text form that `ssh-keygen -k` reads ends a line at `#` and trims space, so `a#1` would revoke
// `a`.
func ValidCertID(s string) bool {
	if s == "" || len(s) > MaxCertID {
		return false
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] > 0x7e || s[i] == '#' {
			return false
		}
	}
	return true
}

// ValidPreviousHash reports whether s is "sha256:" and 64 lower-case hex digits.
func ValidPreviousHash(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	return ok && ValidHex32(hex)
}

// ValidHex32 reports whether s is 32 bytes as 64 lower-case hex digits.
func ValidHex32(s string) bool { return lowerHex(s, 64) }

// ValidHex16 reports whether s is 16 bytes as 32 lower-case hex digits.
func ValidHex16(s string) bool { return lowerHex(s, 32) }

// MaxCIToken is the longest CI token that a request may carry, in bytes. It leaves room for an opaque job token while the
// request still fits its cap, and a signed JWT does not fit.
const MaxCIToken = 256

// ValidCIToken reports whether s is a CI job token: 1 to [MaxCIToken] bytes of ASCII letters, digits, `-`, `_` and `.`. It
// keeps a quote, a space, a slash, a control character and non-ASCII out of whatever header, file name or command a CI
// check passes the token to.
func ValidCIToken(s string) bool {
	if s == "" || len(s) > MaxCIToken {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func lowerHex(s string, digits int) bool {
	if len(s) != digits {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// FingerprintLen is the length in bytes of a SHA256 fingerprint: "SHA256:" and the 43 characters of the unpadded base64 of 32
// bytes, which is 50.
const FingerprintLen = len("SHA256:") + 43

// ValidFingerprint reports whether s is "SHA256:" and the unpadded standard base64 of 32 bytes, as ssh.FingerprintSHA256
// writes it. A string of another length is refused before it is decoded, since a caller without a token can pass any
// string.
func ValidFingerprint(s string) bool {
	body, ok := strings.CutPrefix(s, "SHA256:")
	if !ok || len(s) != FingerprintLen {
		return false
	}
	e := base64.RawStdEncoding
	b, err := e.DecodeString(body)
	return err == nil && len(b) == 32 && e.EncodeToString(b) == body
}

const maxDecimal = len("18446744073709551615")

// ValidDecimal reports whether s is the decimal spelling of an integer from 0 to 2^64-1, with no sign and no leading
// zero, so that every value has 1 spelling. A string longer than 20 digits is refused before it is parsed.
func ValidDecimal(s string) bool {
	if len(s) == 0 || len(s) > maxDecimal {
		return false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && strconv.FormatUint(n, 10) == s
}

// KeyText reports whether s, a key line or a host certificate line, is printable ASCII without a quote or a comma.
// A line break would add a line to the file, a quote or a comma would end an option, and other control characters would
// reach a terminal.
func KeyText(s string) bool {
	return Printable(s) && !strings.ContainsAny(s, "\",")
}

// Text reports whether s is printable ASCII of min to max bytes, which keeps a control character out of the logs and
// consoles that show a signer's own words.
func Text(s string, min, max int) bool { return len(s) >= min && len(s) <= max && Printable(s) }

func Printable(s string) bool {
	for i := range len(s) {
		if !printableByte(s[i]) {
			return false
		}
	}
	return true
}

// Plain is s as text that [Text] accepts up to max bytes: a longer text is cut, and a byte outside printable ASCII
// becomes '?'.
func Plain(s string, max int) string {
	b := []byte(s[:min(len(s), max)])
	for i, c := range b {
		if !printableByte(c) {
			b[i] = '?'
		}
	}
	return string(b)
}

func printableByte(c byte) bool { return c >= 0x20 && c <= 0x7e }
