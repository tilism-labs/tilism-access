package readauth

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// FuzzParse checks that Parse never panics and that a header it accepts is the canonical encoding of claims inside their
// grammars, so that 2 headers never carry the same token.
func FuzzParse(f *testing.F) {
	s := signerN(f, 1)
	good := forge(f, claims(f, s), s, Namespace)
	f.Add(good)
	f.Add(good + ".")
	f.Add(good[:len(good)/2])
	f.Add("")
	f.Add(".")
	f.Add("a.b")
	f.Add(strings.Repeat("A", 100) + "." + strings.Repeat("B", 100))
	f.Fuzz(func(t *testing.T, header string) {
		tok, err := Parse(header)
		if err != nil {
			return
		}
		if got := join(tok.doc, tok.sig); got != header {
			t.Fatalf("accepted a header that is not the spelling of its bytes: %q, whose bytes spell %q", header, got)
		}
		if err := tok.claims.validate(); err != nil {
			t.Fatalf("accepted claims that validate refuses: %v", err)
		}
		again, err := canon.Encode(&tok.claims)
		if err != nil || string(again) != string(tok.doc) {
			t.Fatalf("document is not the canonical encoding of its claims: %v", err)
		}
	})
}
