package runnertest

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update-golden", false, "write the golden files instead of comparing")

// Golden compares got with testdata/golden/<name>.golden. -update-golden writes it instead.
func Golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", "golden", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: goldens are committed, so they are world-readable
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil { //nolint:gosec // G306: as above
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p) //nolint:gosec // G304: p is under the caller's testdata
	if err != nil {
		t.Fatalf("%v (-update-golden to record it)", err)
	}
	if string(want) != got {
		t.Fatalf("%s differs from its golden.\n--- want\n%s--- got\n%s", name, want, got)
	}
}
