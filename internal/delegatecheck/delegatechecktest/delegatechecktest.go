// Package delegatechecktest builds delegate.json files for the tests of the packages that read them. It is never linked into a
// shipped binary.
package delegatechecktest

import (
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ConfigOfSize is the densest canonical config file of exactly size bytes that holds to every cap of its tags, so that only the
// byte cap can refuse it. A size over the cap gives the file that the cap alone refuses.
func ConfigOfSize(t testing.TB, size int) []byte {
	t.Helper()
	dense := delegatecheck.RuleConfig{Agent: "a", Host: "h", Account: "b", MaxTTL: "1m", Commands: slices.Repeat([]string{"c"}, delegatecheck.MaxCommands)}
	encode := func(c delegatecheck.Config) []byte {
		b, err := canon.Encode(&c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var c delegatecheck.Config
	for len(encode(delegatecheck.Config{Rules: append(slices.Clone(c.Rules), dense)})) <= size {
		c.Rules = append(slices.Clone(c.Rules), dense)
	}
	c.Rules[0].Commands = slices.Clone(c.Rules[0].Commands)
	for i, left := 0, size-len(encode(c)); left > 0; i++ {
		grow := min(left, policydoc.MaxCommand-len(c.Rules[0].Commands[i]))
		c.Rules[0].Commands[i] += strings.Repeat("c", grow)
		left -= grow
	}
	b := encode(c)
	if len(b) != size {
		t.Fatalf("the config is %d bytes, want %d", len(b), size)
	}
	return b
}
