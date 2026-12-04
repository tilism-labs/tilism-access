package loopback

import (
	"strings"
	"testing"
)

const (
	chal    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	badChal = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9"
)

func TestAChallengeHasOneSpelling(t *testing.T) {
	state, err := NewState()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		s    string
		ok   bool
	}{
		{"the example's challenge", chal, true},
		{"a state that a sign-in makes", state, true},
		{"unused bits that are not zero", badChal, false},
		{"1 character short", chal[:42], false},
		{"padding", chal + "=", false},
		{"the standard alphabet", strings.Replace(chal, "A", "+", 1), false},
		{"a line break inside", chal[:20] + "\n" + chal[20:42], false},
	}
	for _, tt := range tests {
		if _, ok := ParseChallenge(tt.s); ok != tt.ok {
			t.Errorf("%s: ParseChallenge(%q) = %v, want %v", tt.name, tt.s, ok, tt.ok)
		}
	}
}

func TestTheHandOffsRouteReadsOnlyKnownKeysOnceAndAnIdentityInItsProvidersGrammar(t *testing.T) {
	const state = chal
	base := "code=" + chal + "&state=" + state
	tests := []struct {
		name  string
		query string
		ok    bool
	}{
		{"a GitHub login", base + "&provider=github&identity=%40ada", true},
		{"a passkey's label, which is no email", base + "&provider=passkey&identity=Ada%27s+iPad", true},
		{"a GitHub login with an escape byte", base + "&provider=github&identity=%40bad%1b", false},
		{"a Google identity with no @", base + "&provider=google&identity=ada.example.com", false},
		{"a passkey's label with a bell byte", base + "&provider=passkey&identity=Ada%07", false},
		{"Apple's email", base + "&provider=apple&identity=ada%40example.com", true},
		{"a provider that is none, with no identity", base + "&provider=yahoo", false},
		{"a key that the route has not", base + "&provider=google&next=%2F", false},
		{"an identity twice", base + "&provider=github&identity=%40ada&identity=%40eve", false},
	}
	read := HandoffRoute(state).Read
	for _, tt := range tests {
		if _, ok := read(tt.query); ok != tt.ok {
			t.Errorf("%s: Read(%q) = %v, want %v", tt.name, tt.query, ok, tt.ok)
		}
	}
}
