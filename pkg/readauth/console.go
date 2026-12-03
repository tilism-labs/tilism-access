package readauth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ConsoleNamespace is the SSHSIG namespace of a console sign-in token. Nothing else is signed in it, so no read token,
// call token or policy signature can be presented as a sign-in.
const ConsoleNamespace = "tlmaccess-console"

const (
	maxConsoleDoc  = 768
	maxPath        = 128
	challengeBytes = 32
)

var consoleLimits = canon.Limits{MaxBytes: maxConsoleDoc, MaxDepth: 1, MaxKey: 8, MaxString: maxAudience, MaxEntries: 7, MaxValues: 8, MaxHeld: 4 << 10}

// ConsoleClaims is what the admin key of a console sign-in token signed, in the order RFC 8785 writes the names.
type ConsoleClaims struct {
	Aud  string `bundle:"aud"`
	Chal string `bundle:"chal"`
	Exp  int64  `bundle:"exp"`
	Iat  int64  `bundle:"iat"`
	Key  string `bundle:"key"`
	Path string `bundle:"path"`
	Site string `bundle:"site"`
}

// ConsolePayload returns the bytes that key signs in [ConsoleNamespace] for a console sign-in token, which
// [AssembleConsole] makes the token of. It refuses a nil key, a zero now and a claim that [ParseConsole] would refuse,
// and wraps [ErrMalformed] for each. The 4 strings have disjoint grammars, so 2 of them passed in each other's place
// are refused.
func ConsolePayload(key ssh.PublicKey, aud, chal, path, site string, now time.Time) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: no key", ErrMalformed)
	}
	iat, exp, err := times(now)
	if err != nil {
		return nil, err
	}
	c := ConsoleClaims{Aud: aud, Chal: chal, Exp: exp, Iat: iat, Key: ssh.FingerprintSHA256(key), Path: path, Site: site}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return encode(&c)
}

// AssembleConsole writes the token from payload, [ConsolePayload]'s answer, and sig, the armored SSHSIG of payload in
// [ConsoleNamespace] made by key. It refuses what [ParseConsole] or [ConsoleToken.Verify] would refuse, with the errors
// of [AssembleCall], so that the device learns at once that a token cannot pass.
func AssembleConsole(key ssh.PublicKey, payload, sig []byte) (string, error) {
	return assemble(key, payload, sig, ConsoleNamespace, func(token string) (string, error) {
		t, err := ParseConsole(token)
		if err != nil {
			return "", err
		}
		return t.claims.Key, nil
	})
}

// ConsoleToken is a parsed, unverified console sign-in token. Nothing in it is trusted until the coordinator has
// checked it.
type ConsoleToken struct {
	signed
	claims ConsoleClaims
}

// ParseConsole reads a token by the rules of [Parse], for a document of at most 768 bytes that is canonical JSON of the
// 7 claims of [ConsoleClaims], each inside its grammar, with a lifetime of 1 to [Life] seconds. Every refusal wraps
// [ErrMalformed]. It checks no signature, no time, no audience and no challenge.
func ParseConsole(token string) (*ConsoleToken, error) {
	t := &ConsoleToken{}
	s, err := parseDoc(token, maxConsoleDoc, consoleLimits, &t.claims)
	if err != nil {
		return nil, err
	}
	t.signed = s
	return t, nil
}

// Claims returns what the token says. None of it is verified until [ConsoleToken.Verify] has accepted the token.
func (t *ConsoleToken) Claims() ConsoleClaims { return t.claims }

// Tenant is the TENANT of the audience, which the coordinator looks up and hands to [ConsoleToken.CheckAudience],
// because the token is the only place that names one. It is not trusted until CheckAudience has accepted it.
func (t *ConsoleToken) Tenant() string {
	tenant, _, _ := strings.Cut(t.claims.Aud, " ")
	return tenant
}

// CheckAudience requires the audience to equal, byte for byte, what [Audience] writes for tenant and 1 of services, and
// otherwise wraps [ErrAudience]. The coordinator checks the site and the Origin header next.
func (t *ConsoleToken) CheckAudience(tenant string, services []*svc.Service) error {
	if !(Expect{Tenant: tenant, Services: services}).audience(t.claims.Aud) {
		return fmt.Errorf("%w", ErrAudience)
	}
	return nil
}

// CheckTime is the time check of [Token.Check]: [ErrExpired] at or past the expiry, and [ErrNotYetValid] for an issue
// time more than [Skew] ahead of now.
func (t *ConsoleToken) CheckTime(now time.Time) error {
	return Expect{Now: now}.when(t.claims.Exp, t.claims.Iat)
}

// Verify asks v to check the signature in [ConsoleNamespace] for exactly key, as 1 signature with a need of 1, with the
// errors of [Token.Verify]. A key whose fingerprint is not the claimed one wraps [ErrKey].
func (t *ConsoleToken) Verify(ctx context.Context, v Verifier, key ssh.PublicKey) (sshsig.Verified, error) {
	return t.verify(ctx, v, ConsoleNamespace, t.claims.Key, key)
}

// validate is what [ParseConsole] and [ConsolePayload] share, so a document that is made is one that parses.
func (c *ConsoleClaims) validate() error {
	if err := validateCommon(c.Aud, c.Key, c.Exp, c.Iat); err != nil {
		return err
	}
	if !ValidChallenge(c.Chal) {
		return fmt.Errorf("%w: chal is not the unpadded URL-safe base64 of %d bytes", ErrMalformed, challengeBytes)
	}
	if !ValidPath(c.Path) {
		return fmt.Errorf("%w: path is not a return path", ErrMalformed)
	}
	if policydoc.ValidConsoleURL(c.Site) != nil {
		return fmt.Errorf("%w: site is not a console origin in its 1 spelling of at most %d bytes", ErrMalformed, policydoc.MaxConsoleURL)
	}
	return nil
}

// ValidChallenge reports whether s is the unpadded URL-safe base64 of exactly 32 bytes in its 1 spelling, 43 characters
// with the 2 unused bits of the last one zero. It is the 1 grammar of every challenge and state, so the console, the
// device and this package cannot accept different spellings.
func ValidChallenge(s string) bool {
	b, err := decode64(s, challengeBytes)
	return err == nil && len(b) == challengeBytes
}

// ValidPath reports whether s is a return path: 1 to 128 bytes, starting with "/" and not with "//", each byte printable
// ASCII other than `"`, "#" and `\`. Every `\` is refused, so a browser that reads `\` as "/" never reads the path as
// another origin.
func ValidPath(s string) bool {
	if len(s) < 1 || len(s) > maxPath || s[0] != '/' || (len(s) > 1 && s[1] == '/') {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '#' || c == '\\' {
			return false
		}
	}
	return true
}
