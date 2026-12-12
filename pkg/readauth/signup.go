package readauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// SignUpNamespace is the SSHSIG namespace of the sign-up claims. Nothing else is signed in it.
const SignUpNamespace = "tlmaccess-signup"

const (
	maxSignUpAudience = 187
	MinVerifier       = 43
	MaxVerifier       = 128
	verifierBytes     = 32
)

// signUpClaims holds its fields in the order RFC 8785 writes the names. It is unexported because no function reads one:
// the device and the coordinator each build it with [SignUpPayload].
type signUpClaims struct {
	AdminKeys    []string `bundle:"admin_keys"`
	Aud          string   `bundle:"aud"`
	CodeHash     string   `bundle:"code_hash"`
	ReadKeys     []string `bundle:"read_keys"`
	RecoveryKeys []string `bundle:"recovery_keys"`
	Threshold    int64    `bundle:"threshold"`
}

// SignUpAudience writes the sign-up audience of s: the URL and the pin of [Audience] joined by 1 space, with no tenant,
// because the sign-up is what makes the tenant. It wraps [ErrAudience] for a nil or zero s and for an audience over 187
// bytes.
func SignUpAudience(s *svc.Service) (string, error) {
	aud, err := serviceAudience(s)
	if err != nil {
		return "", err
	}
	if err := validSignUpAudience(aud); err != nil {
		return "", fmt.Errorf("%w: %w", ErrAudience, err)
	}
	return aud, nil
}

func validSignUpAudience(aud string) error {
	if len(aud) > maxSignUpAudience {
		return fmt.Errorf("sign-up audience is over %d bytes", maxSignUpAudience)
	}
	return validServiceAudience(aud)
}

// SignUpPayload returns the bytes that each admin key of a sign-up's anchor signs in [SignUpNamespace]. Each array keeps
// the caller's order and each line its bytes, comment included, because the coordinator builds the same bytes from the
// request it receives. It refuses what a reader of the object would and wraps [ErrMalformed], and a refusal names a field
// and an index, never a key.
func SignUpPayload(aud, codeHash string, admin, read, recovery []string, threshold int) ([]byte, error) {
	if err := validSignUpAudience(aud); err != nil {
		return nil, fmt.Errorf("%w: aud: %w", ErrMalformed, err)
	}
	if !names.ValidPreviousHash(codeHash) {
		return nil, fmt.Errorf("%w: code_hash is not sha256: and 64 lower-case hex digits", ErrMalformed)
	}
	adminKeys, err := keyLines("admin_keys", admin, bundle.MaxAdminKeys)
	if err != nil {
		return nil, err
	}
	readKeys, err := keyLines("read_keys", read, policydoc.MaxAnchorReadKeys)
	if err != nil {
		return nil, err
	}
	recoveryKeys, err := keyLines("recovery_keys", recovery, bundle.MaxRecoveryKeys)
	if err != nil {
		return nil, err
	}
	if err := policydoc.CheckAnchorReadKeys(policydoc.Anchor{Keys: admin, Threshold: threshold}, read); err != nil {
		return nil, fmt.Errorf("%w: the anchor: %w", ErrMalformed, err)
	}
	if err := policydoc.CheckRecoveryIdentities(adminKeys, readKeys, recoveryKeys); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return encode(&signUpClaims{AdminKeys: admin, Aud: aud, CodeHash: codeHash, ReadKeys: read, RecoveryKeys: recovery, Threshold: int64(threshold)})
}

// keyLines parses 1 to most key lines of the field what with [names.KeyLine], and wraps [ErrMalformed] with the index of
// the first bad line. The refusal holds no line, so no key reaches an error.
func keyLines(what string, lines []string, most int) ([]ssh.PublicKey, error) {
	if len(lines) < 1 || len(lines) > most {
		return nil, fmt.Errorf("%w: %d %s, want 1 to %d", ErrMalformed, len(lines), what, most)
	}
	keys := make([]ssh.PublicKey, len(lines))
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("%w: %s %d is not a key line", ErrMalformed, what, i)
		}
		keys[i] = k
	}
	return keys, nil
}

// SignUpCodeHash is "sha256:" and the lower-case hex SHA-256 of the code's 43 ASCII bytes, never of the bytes it
// decodes to. It wraps [ErrMalformed] for a code outside the challenge grammar ([ValidChallenge]).
func SignUpCodeHash(code string) (string, error) {
	if !ValidChallenge(code) {
		return "", fmt.Errorf("%w: the sign-up code is not the unpadded URL-safe base64 of %d bytes", ErrMalformed, challengeBytes)
	}
	return BodyHash([]byte(code)), nil
}

// NewVerifier makes a PKCE verifier of 32 random bytes, which is 43 characters of the URL-safe base64 alphabet. It
// returns an error, and never a verifier, when the system's random source fails.
func NewVerifier() (string, error) { return newVerifierFrom(rand.Reader) }

func newVerifierFrom(r io.Reader) (string, error) {
	b := make([]byte, verifierBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("readauth: no random bytes for a verifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ValidVerifier reports whether v is a PKCE verifier: 43 to 128 letters, digits, "-", ".", "_" and "~". It is the 1
// grammar that the device's [S256] and the coordinator's wire check both hold.
func ValidVerifier(v string) bool {
	return len(v) >= MinVerifier && len(v) <= MaxVerifier && allOf(v, unreserved)
}

// S256 is the PKCE challenge of verifier: the unpadded URL-safe base64 of the SHA-256 of the verifier's ASCII bytes. It
// wraps [ErrMalformed] for a verifier that [ValidVerifier] refuses, and the refusal holds no part of it.
func S256(verifier string) (string, error) {
	if !ValidVerifier(verifier) {
		return "", fmt.Errorf("%w: a PKCE verifier is %d to %d letters, digits and - . _ ~", ErrMalformed, MinVerifier, MaxVerifier)
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func unreserved(c byte) bool { return alnum(c) || c == '-' || c == '.' || c == '_' || c == '~' }

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

func allOf(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

// MethodEmail returns s and true when s is an email of the [ValidEmail] grammar, and "" and false otherwise, so an
// address outside the grammar is left out and never rewritten.
func MethodEmail(s string) (string, bool) {
	if !ValidEmail(s) {
		return "", false
	}
	return s, true
}

// ValidEmail reports whether s is an email: 3 to 254 bytes of printable ASCII from 0x21 to 0x7E other than `"` and `\`,
// with exactly 1 "@" that is neither the first nor the last byte. It exports pkg/names' rule for the coordinator's
// module, which can't import internal/.
func ValidEmail(s string) bool { return names.ValidEmail(s) }

// ValidGitHubLogin reports whether s is a GitHub login: 1 to 39 ASCII letters, digits and hyphens. Its 1 owner is
// pkg/names, as [ValidEmail]'s is.
func ValidGitHubLogin(s string) bool { return names.ValidGitHubLogin(s) }

// ValidIdentityDisplay reports whether s is how a sign-in identity of method is shown to its owner: "@" and a GitHub
// login for github, a passkey's label of pkg/names for passkey, and an email for apple and google. An unknown method
// has no display. Each grammar is printable ASCII, so a display that passes writes no control byte to a terminal.
func ValidIdentityDisplay(method, s string) bool {
	switch names.DisplayOf(method) {
	case names.DisplayLogin:
		login, ok := strings.CutPrefix(s, "@")
		return ok && names.ValidGitHubLogin(login)
	case names.DisplayLabel:
		return names.ValidPasskeyLabel(s)
	case names.DisplayEmail:
		return names.ValidEmail(s)
	case names.DisplayNone:
		return false
	}
	return false
}
