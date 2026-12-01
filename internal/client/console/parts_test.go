package console

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func TestTheSignInCodeIsTheSpecsFormula(t *testing.T) {
	b, ok := parseChallenge(chal)
	if !ok {
		t.Fatalf("the example's challenge %q is refused", chal)
	}
	for i := range b {
		if b[i] != byte(i) {
			t.Fatalf("the example's challenge spells %x, want the bytes 0x00 to 0x1F", b)
		}
	}
	if got := join.FormatCode(codeOf(b)); got != "4THF-4T1A" {
		t.Errorf("the code is %s, want 4THF-4T1A", got)
	}
}

func TestAChallengeHasOneSpelling(t *testing.T) {
	state, err := newState()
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
		if _, ok := parseChallenge(tt.s); ok != tt.ok {
			t.Errorf("%s: parseChallenge(%q) = %v, want %v", tt.name, tt.s, ok, tt.ok)
		}
	}
}

func TestCheckPathHoldsAReturnPathToItsGrammar(t *testing.T) {
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"the console's first page", "/", true},
		{"a page with a query", "/servers?tag=prod", true},
		{"128 bytes", "/" + strings.Repeat("a", 127), true},
		{"129 bytes", "/" + strings.Repeat("a", 128), false},
		{"empty", "", false},
		{"no leading slash", "servers", false},
		{"another origin", "//elsewhere.example.com", false},
		{"a backslash", `/\elsewhere.example.com`, false},
		{"a space", "/a b", false},
		{"a quote", `/a"b`, false},
		{"a fragment", "/a#b", false},
		{"a byte outside ASCII", "/é", false},
	}
	for _, tt := range tests {
		if err := CheckPath(tt.path); (err == nil) != tt.ok || (err != nil && !errors.Is(err, ErrPath)) {
			t.Errorf("%s: CheckPath(%q) = %v, want ok %v", tt.name, tt.path, err, tt.ok)
		}
	}
}

func TestStatePinsSavesThePinInTheOwnerState(t *testing.T) {
	tests := []struct {
		name string
		site string
		want string
	}{
		{"a console origin", site, site},
		{"an origin that is not a console_url", "http://console.example.com", otherSite},
	}
	for _, tt := range tests {
		dir := t.TempDir()
		s := keys.State{ConsoleSite: otherSite}
		if err := keys.Save(dir, s); err != nil {
			t.Fatal(err)
		}
		p := StatePins{Dir: dir, State: &s}
		err := p.Pin(tt.site)
		if (err == nil) != (tt.want == tt.site) {
			t.Errorf("%s: Pin = %v", tt.name, err)
		}
		saved, err := keys.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := p.Pinned(); got != tt.want || saved.ConsoleSite != tt.want {
			t.Errorf("%s: pinned %q in the state and %q on disk, want %q", tt.name, got, saved.ConsoleSite, tt.want)
		}
	}
}
