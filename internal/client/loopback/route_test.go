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
