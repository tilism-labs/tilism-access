package bundletie

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestThePackageImportsOnlyWhatTheTieNeeds(t *testing.T) {
	allowed := []string{"github.com/tilism-labs/tilism-access/internal/canon", "github.com/tilism-labs/tilism-access/internal/names", "github.com/tilism-labs/tilism-access/pkg/bundle", "github.com/tilism-labs/tilism-access/pkg/policydoc"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") && !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s, which is neither in the standard library nor one of %v", file, path, allowed)
			}
			if path == "net" || strings.HasPrefix(path, "net/") || path == "os/exec" || path == "syscall" {
				t.Errorf("%s imports %s", file, path)
			}
		}
	}
	if checked < 2 {
		t.Fatalf("read %d source files, so the glob found none of this package's", checked)
	}
}
