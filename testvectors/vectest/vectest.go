// Package vectest holds a package to its family of the corpus, for the tests of pkg/bundle, pkg/policydoc and
// pkg/auditlog. The family has exactly the ids the test lists, and every exported refusal sentinel has a case or is
// named as one that only a stateful check returns.
package vectest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/testvectors"
)

type Family struct {
	Name string
	// IDs is the exact set of case ids, so that a deleted case fails and a case nobody listed fails too.
	IDs []string
	// ErrorsFile is the file of the package that declares its sentinels, which the test reads to find every exported
	// error: a new sentinel with no case, and not named as stateful only, fails.
	ErrorsFile string
	// Sentinels maps a reason, which is the name of a sentinel without its Err prefix, to the sentinel.
	Sentinels map[string]error
	// StatefulOnly maps the reason of each sentinel that only a stateful check returns to the exported checks that
	// return it. A sentinel goes here only when Parse cannot return it.
	StatefulOnly map[string]string
}

// Check loads the family, holds it to f, and returns its cases.
func Check(t *testing.T, f Family) []testvectors.Case {
	t.Helper()
	cases, err := testvectors.Load(f.Name)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	reasons := map[string]bool{}
	for _, c := range cases {
		if have[c.ID] {
			t.Errorf("case id %s is in the manifest twice", c.ID)
		}
		have[c.ID] = true
		if (c.Reason != "") != (c.Want == testvectors.Refuse) {
			t.Errorf("case %s wants %s with the reason %q, and only a refusal has a reason", c.ID, c.Want, c.Reason)
		}
		if c.Want != testvectors.Accept && c.Want != testvectors.Refuse {
			t.Errorf("case %s: want is %q, which is not accept or refuse", c.ID, c.Want)
		}
		if _, ok := f.Sentinels[c.Reason]; c.Reason != "" && !ok {
			t.Errorf("case %s: the reason %q has no sentinel in this harness", c.ID, c.Reason)
		}
		reasons[c.Reason] = true
	}
	for _, id := range f.IDs {
		if !have[id] {
			t.Errorf("no case %s", id)
		}
	}
	for _, c := range cases {
		if !slices.Contains(f.IDs, c.ID) {
			t.Errorf("case %s is not in the list of ids this test holds the family to", c.ID)
		}
	}

	declared := sentinelNames(t, f.ErrorsFile)
	for reason, checks := range f.StatefulOnly {
		switch {
		case !slices.Contains(declared, reason):
			t.Errorf("%s is listed as stateful only and is no sentinel of %s", reason, f.ErrorsFile)
		case checks == "":
			t.Errorf("%s is listed as stateful only with no check that returns it", reason)
		case reasons[reason]:
			t.Errorf("%s is listed as stateful only and has a case, so Parse returns it", reason)
		}
	}
	for _, reason := range declared {
		if _, stateful := f.StatefulOnly[reason]; !stateful && !reasons[reason] {
			t.Errorf("no case has the reason %s, and it is not listed as one that only a stateful check returns", reason)
		}
	}
	return cases
}

func sentinelNames(t *testing.T, file string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range parsed.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, name := range vs.Names {
				if reason, ok := strings.CutPrefix(name.Name, "Err"); ok && name.IsExported() {
					out = append(out, reason)
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s declares no sentinel, so the check would pass for any package", file)
	}
	return out
}
