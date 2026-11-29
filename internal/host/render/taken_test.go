package render

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestRenderWritesTheAgentsThatTheRecordsTake(t *testing.T) {
	g := fixture(t, func(g *bundle.Grants) {
		g.Agents = ents(t,
			bundle.Entry[bundle.Agent]{Name: "a", Value: bundle.Agent{Keys: bundle.NewList(key(10))}},
			bundle.Entry[bundle.Agent]{Name: "b", Value: bundle.Agent{Keys: bundle.NewList(key(11))}})
	})
	for _, row := range []struct {
		name string
		add  []bundle.Target
		want []string
	}{
		{"no records", nil, nil},
		{"a key entry on a's key", []bundle.Target{{Key: key(10)}}, []string{"a"}},
		{"a routine ID entry naming a", []bundle.Target{{CA: key(3), ID: "a"}}, []string{"a"}},
		{"an ID entry under a delegation's key naming a", []bundle.Target{{CA: key(4), ID: "a"}}, nil},
		{"entries that take a and b", []bundle.Target{{Key: key(11)}, {CA: key(3), ID: "a"}}, []string{"a", "b"}},
		{"a routine ID entry naming a, and the routine CA revoked", []bundle.Target{{CA: key(3), ID: "a"}, {Key: key(3)}}, []string{"a"}},
	} {
		in := input(g)
		if len(row.add) > 0 {
			in.Revoked = revoked(t, g, row.add...)
		}
		got, err := ParseTaken(mustRender(t, in).Files[TakenFile].Data)
		if err != nil || !slices.Equal(got, row.want) {
			t.Errorf("%s: taken = %v, %v; want %v", row.name, got, err, row.want)
		}
	}
}

func overMaxTaken() string {
	var b strings.Builder
	for i := range 257 {
		fmt.Fprintf(&b, "a%031d\n", i)
	}
	return b.String()
}

func TestParseTakenRefusesWhatRenderNeverWrites(t *testing.T) {
	for _, row := range []struct{ name, raw, want string }{
		{"names out of order", "b\na\n", "parsed a taken list out of order"},
		{"a repeated name", "a\na\n", "parsed a taken list with a repeated name"},
		{"a name outside the grammar", "Root\n", "parsed a name outside names.ValidAccount"},
		{"no newline on the last line", "a\nb", "parsed a taken list with no last newline"},
		{"a blank line", "a\n\nb\n", "parsed a taken list with a blank line"},
		{"over MaxTaken", overMaxTaken(), "parsed a taken list over MaxTaken"},
	} {
		if got, err := ParseTaken([]byte(row.raw)); err == nil {
			t.Errorf("%s: %s: %d names", row.name, row.want, len(got))
		}
	}
	if got, err := ParseTaken([]byte("a\nb_c\n")); err != nil || !slices.Equal(got, []string{"a", "b_c"}) {
		t.Errorf("ParseTaken of a sorted list = %v, %v", got, err)
	}
	if got, err := ParseTaken(nil); err != nil || len(got) != 0 {
		t.Errorf("ParseTaken of an empty file = %v, %v; want no agents", got, err)
	}
}

func TestHasBoundedLineFindsOnlyTheLineThatRenderWrote(t *testing.T) {
	g := fixture(t)
	file := func(in Input) []byte { return mustRender(t, in).Files["keys/deploy"].Data }
	whole := file(input(g))
	gone := file(input(g, func(in *Input) {
		in.Revoked = revoked(t, g, bundle.Target{CA: key(4), Principal: "db@s2"})
	}))
	noExpiry := regexp.MustCompile(`,expiry-time="[0-9]+"`).ReplaceAll(whole, nil)
	for _, row := range []struct {
		name               string
		file               []byte
		ca                 byte
		principal, command string
		want               bool
	}{
		{"D, db@s2, /bin/db", whole, 4, "db@s2", "/bin/db", true},
		{"D's other key, db@s2, /bin/db", whole, 5, "db@s2", "/bin/db", true},
		{`D, db@s2, ""`, whole, 4, "db@s2", "", false},
		{"D, db@s2, /bin/other", whole, 4, "db@s2", "/bin/other", false},
		{"D, rb@s2, /bin/db", whole, 4, "rb@s2", "/bin/db", false},
		{"the routine CA, db@s2, /bin/db", whole, 3, "db@s2", "/bin/db", false},
		{"the routine CA, rb@s2, /bin/rb, with an expiry-time and a from", whole, 3, "rb@s2", "/bin/rb", true},
		{"D, db@s2, /bin/db, after a principal entry", gone, 4, "db@s2", "/bin/db", false},
		{"D, db@s2, /bin/db, with no expiry-time", noExpiry, 4, "db@s2", "/bin/db", false},
	} {
		if got := HasBoundedLine(row.file, pubKey(row.ca), row.principal, row.command); got != row.want {
			t.Errorf("%s: HasBoundedLine = %v; want %v", row.name, got, row.want)
		}
	}
	if HasBoundedLine(append(slices.Clone(whole), make([]byte, MaxKeysFile)...), pubKey(4), "db@s2", "/bin/db") {
		t.Error("a keys file over MaxKeysFile: HasBoundedLine = true; want false")
	}
}
