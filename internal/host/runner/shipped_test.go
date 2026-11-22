package runner_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// supportImports are the packages that loosen a floor check, fake the seam or gate the tests that need root or a VM,
// each with the only non-test files that may import it.
var supportImports = map[string][]string{
	modPath + "/internal/host/runner/runnertest":         nil,
	modPath + "/internal/host/rootowned/rootownedtest":   nil,
	modPath + "/internal/host/rootowned/internal/seam":   {hostDir + "/rootowned/rootowned.go", hostDir + "/rootowned/rootownedtest/rootownedtest.go"},
	modPath + "/internal/host/generation/generationtest": nil,
	modPath + "/internal/host/generation/internal/seam":  {hostDir + "/generation/generation.go", hostDir + "/generation/generationtest/generationtest.go"},
	modPath + "/internal/host/lockout/lockouttest":       nil,
	modPath + "/internal/citier":                         nil,
}

// unsafeAllowed lists the shipped files that may import unsafe, each with its reason, and each must be generated
// code. go:linkname is allowed nowhere.
var unsafeAllowed = map[string]string{
	"pkg/proto/agent/v1/agent.pb.go":       "protoc-gen-go output",
	"pkg/proto/approver/v1/approver.pb.go": "protoc-gen-go output",
	"pkg/proto/ca/v1/ca.pb.go":             "protoc-gen-go output",
	"pkg/proto/common/v1/common.pb.go":     "protoc-gen-go output",
	"pkg/proto/common/v1/options.pb.go":    "protoc-gen-go output",
	"pkg/proto/hostsync/v1/hostsync.pb.go": "protoc-gen-go output",
	"pkg/proto/owner/v1/owner.pb.go":       "protoc-gen-go output",
}

// shippedViolations lists each non-test file that imports a test-support package outside its permitted importers, imports
// unsafe outside unsafeAllowed, or carries a go:linkname directive. These reach past the type system and could rebuild a
// banned call that the name checks cannot see.
func shippedViolations(top string) (found []string, files int, err error) {
	fset := token.NewFileSet()
	err = filepath.WalkDir(top, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, _ := filepath.Rel(top, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution|parser.ParseComments)
		if perr != nil {
			return perr
		}
		files++
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			allowed, support := supportImports[p]
			switch {
			case support && !slices.Contains(allowed, rel):
				found = append(found, fmt.Sprintf("%s:%d imports the test-support package %s", rel, fset.Position(im.Pos()).Line, p))
			case p == "unsafe" && unsafeAllowed[rel] == "" && rawCallExempt[rel].why == "":
				found = append(found, fmt.Sprintf("%s:%d imports unsafe", rel, fset.Position(im.Pos()).Line))
			}
		}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.HasPrefix(c.Text, "//go:linkname") {
					found = append(found, fmt.Sprintf("%s:%d uses go:linkname", rel, fset.Position(c.Pos()).Line))
				}
			}
		}
		return nil
	})
	return found, files, err
}

var generatedHeader = regexp.MustCompile(`^// Code generated .* DO NOT EDIT\.$`)

func unsafeListProblems(top string, allowed map[string]string) (found []string) {
	for rel := range allowed {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(top, filepath.FromSlash(rel)), nil, parser.ParseComments|parser.PackageClauseOnly)
		if err != nil {
			found = append(found, fmt.Sprintf("%s is listed in unsafeAllowed and cannot be read: %v", rel, err))
			continue
		}
		generated := false
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				generated = generated || (cg.End() < f.Package && generatedHeader.MatchString(c.Text))
			}
		}
		if !generated {
			found = append(found, fmt.Sprintf("%s is listed in unsafeAllowed but is not marked as generated code", rel))
		}
	}
	slices.Sort(found)
	return found
}

func TestNoShippedFileBreaksTheModuleRules(t *testing.T) {
	found, files, err := shippedViolations(modRoot)
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 {
		t.Fatalf("only %d source files scanned: the module moved", files)
	}
	for _, f := range found {
		t.Error(f)
	}
	for _, f := range unsafeListProblems(modRoot, unsafeAllowed) {
		t.Error(f)
	}
}

func TestShippedGuardFindsEachPatternAndSparesTestFilesAndListedUnsafe(t *testing.T) {
	const seam = "package s\n\nimport _ \"" + imp + "internal/host/rootowned/internal/seam\"\n"
	top := tree(t, map[string]string{
		"internal/host/a/a.go":                                   "package a\n\nimport _ \"" + imp + "internal/host/runner/runnertest\"\n",
		"internal/host/b/b.go":                                   "package b\n\nimport t \"" + imp + "internal/host/rootowned/rootownedtest\"\n\nvar _ = t.Trust\n",
		"internal/host/b/b_test.go":                              "package b\n\nimport (\n\t_ \"" + imp + "internal/host/rootowned/rootownedtest\"\n\t_ \"unsafe\"\n)\n\n//go:linkname x y.z\nvar x int\n",
		"internal/host/c/c.go":                                   "package c\n\nimport _ \"unsafe\"\n",
		"internal/host/d/d.go":                                   "package d\n\nimport _ \"unsafe\" // unlisted\n\n//go:linkname x y.z\nvar x int\n",
		"internal/host/e/e.go":                                   "package e\n\n// go:linkname in prose, and \"//go:linkname\" in a string, are not directives\nvar _ = \"//go:linkname\"\n",
		"internal/host/rootowned/rootowned.go":                   seam,
		"internal/host/rootowned/rootownedtest/rootownedtest.go": seam,
		"internal/host/f/f.go":                                   seam,
		"pkg/proto/common/v1/common.pb.go":                       "package v1\n\nimport _ \"unsafe\"\n",
	})
	found, _, err := shippedViolations(top)
	if err != nil {
		t.Fatal(err)
	}
	check(t, found, []string{
		"a.go:3 imports the test-support package github.com/tilism-labs/tilism-access/internal/host/runner/runnertest",
		"b.go:3 imports the test-support package github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest",
		"c.go:3 imports unsafe",
		"d.go:3 imports unsafe",
		"d.go:5 uses go:linkname",
		"f.go:3 imports the test-support package github.com/tilism-labs/tilism-access/internal/host/rootowned/internal/seam",
	})
}
