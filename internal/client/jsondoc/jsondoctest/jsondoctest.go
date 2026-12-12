// Package jsondoctest reads the examples of cmd/tlmaccess/JSON.md for the tests that hold each to the bytes of its command.
package jsondoctest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

var block = regexp.MustCompile("(?s)```json\n(.*?)```")

// Examples is the fenced `json` blocks of the section of JSON.md headed heading, in order, each compacted and ending in a
// newline as its command prints it. It fails t for a file that can't be read, a missing section and an example that is not
// JSON.
func Examples(t testing.TB, heading string) []string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("jsondoctest can't find its own source file")
	}
	path := filepath.Join(filepath.Dir(here), "..", "..", "..", "..", "cmd", "tlmaccess", "JSON.md")
	md, err := os.ReadFile(path) //nolint:gosec // G304: the schema file of this module
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(md), "\n## "+heading+"\n")
	if !ok {
		t.Fatalf("%s has no section headed %q", path, heading)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var examples []string
	for _, m := range block.FindAllStringSubmatch(section, -1) {
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(m[1])); err != nil {
			t.Fatalf("example %d of %q is not JSON: %v", len(examples)+1, heading, err)
		}
		compact.WriteByte('\n')
		examples = append(examples, compact.String())
	}
	return examples
}
