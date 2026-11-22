package cahost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureDirRefusesWhatSomeoneElseLeftInItsPlace(t *testing.T) {
	for _, row := range []struct {
		name  string
		place func(t *testing.T, path, elsewhere string)
	}{
		{"a directory with a wider mode", func(t *testing.T, path, _ string) {
			must(t, os.Mkdir(path, 0o750))
			must(t, os.Chmod(path, 0o750)) //nolint:gosec // G302: the group access is what the row plants, against a umask that would strip it
		}},
		{"a link to a directory", func(t *testing.T, path, elsewhere string) {
			must(t, os.Symlink(elsewhere, path))
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			path, elsewhere := filepath.Join(root, "state"), filepath.Join(root, "elsewhere")
			must(t, os.Mkdir(elsewhere, 0o500))
			row.place(t, path, elsewhere)
			if err := ensureDir(path, 0o700, installer()); err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("ensureDir = %v; want a refusal that names %s", err, path)
			}
			if fi, err := os.Stat(elsewhere); err != nil || fi.Mode().Perm() != 0o500 {
				t.Errorf("the directory behind the place is %v, %v; want it untouched at 0500", fi, err)
			}
		})
	}
}
