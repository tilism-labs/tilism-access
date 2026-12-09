package helper

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func unlisted(deps []string, allowed string) (bad []string) {
	list := strings.Fields(allowed)
	for _, d := range deps {
		rel, ok := strings.CutPrefix(d, "github.com/tilism-labs/tilism-access/")
		if ok && !strings.HasPrefix(rel, "cmd/tilism/internal/helper") && !slices.Contains(list, rel) {
			bad = append(bad, d)
		}
	}
	return bad
}

// The helper decides what the owner is shown, so a CLI change must not change it: it links only the packages that
// ci/helper-imports.txt lists, never internal/client or internal/signer.
func TestTheHelperLinksOnlyThePackagesOfItsAllowList(t *testing.T) {
	allowed, err := os.ReadFile("../../../../ci/helper-imports.txt")
	if err != nil {
		t.Fatal(err)
	}
	if bad := unlisted([]string{"github.com/tilism-labs/tilism-access/internal/client/policy"}, string(allowed)); len(bad) != 1 {
		t.Fatalf("the check passes a planted CLI package: %v", bad)
	}
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil || !strings.Contains(string(out), "github.com/tilism-labs/tilism-access/pkg/policydoc\n") {
		t.Fatalf("go list gave no dependencies that look like the helper's: %v", err)
	}
	for _, d := range unlisted(strings.Fields(string(out)), string(allowed)) {
		t.Errorf("the helper links %s, which ci/helper-imports.txt does not list", d)
	}
}
