package loopback

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// ChallengeSize is the bytes that a challenge, a code and a run's state spell.
const ChallengeSize = 32

const (
	statePrefix = "state="
	chalPrefix  = "&chal="
	refusedTail = "&error=refused"
)

// ConsoleRoute is the console's route: a GET of /console whose query is exactly `state=S&chal=C` or
// `state=S&error=refused`, with S equal to state byte for byte and C in the challenge grammar. Any other spelling,
// another field order included, is not read.
func ConsoleRoute(state string) Route {
	return Route{Path: "/console", Read: func(query string) (Fields, bool) {
		rest, ok := strings.CutPrefix(query, statePrefix)
		if !ok || len(rest) < len(state) || !sameState(rest[:len(state)], state) {
			return Fields{}, false
		}
		tail := rest[len(state):]
		if tail == refusedTail {
			return Fields{Refused: true}, true
		}
		c, ok := strings.CutPrefix(tail, chalPrefix)
		if !ok || !readauth.ValidChallenge(c) {
			return Fields{}, false
		}
		return Fields{Value: c}, true
	}}
}

var providers = map[string]bool{"apple": true, "github": true, "google": true, "passkey": true}

var handoffKeys = map[string]bool{"code": true, "provider": true, "state": true, "identity": false}

// HandoffRoute is the route of the hand-off's redirect to the CLI: a GET of /callback whose query holds `code`,
// `provider` and `state` once each, `identity` at most once, and no other key. The state must equal state byte for
// byte, the code be in the challenge grammar, the provider one of [providers], and the identity "@" and a GitHub login
// for github and an email otherwise.
func HandoffRoute(state string) Route {
	return Route{Path: "/callback", Read: func(query string) (Fields, bool) {
		v, err := url.ParseQuery(query)
		if err != nil {
			return Fields{}, false
		}
		for k, vs := range v {
			if _, known := handoffKeys[k]; !known || len(vs) != 1 {
				return Fields{}, false
			}
		}
		for k, required := range handoffKeys {
			if required && !v.Has(k) {
				return Fields{}, false
			}
		}
		f := Fields{Value: v.Get("code"), Provider: v.Get("provider"), Identity: v.Get("identity")}
		if !sameState(v.Get("state"), state) || !readauth.ValidChallenge(f.Value) || !providers[f.Provider] ||
			(v.Has("identity") && !validIdentity(f.Provider, f.Identity)) {
			return Fields{}, false
		}
		return f, true
	}}
}

// validIdentity reports whether identity is the display of an identity of provider: "@" and a GitHub login for github, and
// an email for every other provider.
func validIdentity(provider, identity string) bool {
	if provider == "github" {
		login, ok := strings.CutPrefix(identity, "@")
		return ok && readauth.ValidGitHubLogin(login)
	}
	return readauth.ValidEmail(identity)
}

// NewState is a run's state: 32 bytes from the system's random source, written in the challenge grammar. It fails only
// when the random source does.
func NewState() (string, error) {
	var b [ChallengeSize]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("loopback: making the sign-in's state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ParseChallenge returns the 32 bytes that s spells when s is in the challenge grammar, which [readauth.ValidChallenge]
// alone holds, and false for any other s.
func ParseChallenge(s string) ([ChallengeSize]byte, bool) {
	var b [ChallengeSize]byte
	if !readauth.ValidChallenge(s) {
		return b, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || copy(b[:], raw) != ChallengeSize {
		return [ChallengeSize]byte{}, false
	}
	return b, true
}
