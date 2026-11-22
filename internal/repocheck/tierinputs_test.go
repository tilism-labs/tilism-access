package repocheck

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func moduleDirs(t *testing.T, args ...string) []string {
	t.Helper()
	root := moduleRoot(t)
	args = append([]string{"list", "-deps", "-f", "{{if .Module}}{{if .Module.Main}}{{.Dir}}{{end}}{{end}}"}, args...)
	cmd := exec.CommandContext(t.Context(), "go", args...) //nolint:gosec // G204: the patterns are literals and paths git lists
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	var dirs []string
	for _, abs := range strings.Fields(string(out)) {
		rel, err := filepath.Rel(root, abs)
		if err != nil {
			t.Fatalf("%s is not under the module root %s: %v", abs, root, err)
		}
		if rel = filepath.ToSlash(rel); !slices.Contains(dirs, rel) {
			dirs = append(dirs, rel)
		}
	}
	slices.Sort(dirs)
	return dirs
}
