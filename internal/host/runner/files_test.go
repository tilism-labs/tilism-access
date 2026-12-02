package runner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a test fixture
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func names(t *testing.T, d string) []string {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestWriteFileReplacesAtExactlyTheModeAndLeavesNoTemporary(t *testing.T) {
	d := dir(t)
	target := filepath.Join(d, "10-tilism")
	put(t, target, "old", 0o600)
	var h Host
	if err := h.WriteFile(target, []byte("new"), 0o440); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o440 || read(t, target) != "new" {
		t.Fatalf("%v %v", fi, err)
	}
	tmp, err := h.WriteTemp(d, ".tilism-check-", []byte("tmp"), 0o440)
	if err != nil || !strings.HasPrefix(filepath.Base(tmp), ".tilism-check-") || read(t, tmp) != "tmp" {
		t.Fatalf("WriteTemp = %q, %v", tmp, err)
	}
	if got := names(t, d); len(got) != 2 {
		t.Fatalf("WriteFile left a temporary file: %q", got)
	}
}

func TestWriteFileFailureLeavesTheTargetAndNoTemporary(t *testing.T) {
	d := dir(t)
	target := filepath.Join(d, "target")
	if err := os.MkdirAll(filepath.Join(target, "inner"), 0o755); err != nil { //nolint:gosec // G301: a fixture
		t.Fatal(err)
	}
	var h Host
	if err := h.WriteFile(target, []byte("x"), 0o644); err == nil {
		t.Fatal("WriteFile over a directory succeeded")
	}
	if got := names(t, d); len(got) != 1 || got[0] != "target" {
		t.Fatalf("directory holds %q", got)
	}
}

func TestWriteNewRefusesAnythingAlreadyAtThePath(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, d, path, bystander string)
	}{
		{"a regular file", func(t *testing.T, _, path, _ string) { put(t, path, "mine", 0o600) }},
		{"a link to a file", func(t *testing.T, _, path, by string) { link(t, by, path) }},
		{"a dangling link", func(t *testing.T, d, path, _ string) { link(t, filepath.Join(d, "nowhere"), path) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := dir(t)
			path, by := filepath.Join(d, "tmp"), filepath.Join(d, "bystander")
			put(t, by, "untouched", 0o600)
			c.setup(t, d, path, by)
			if err := writeNew(path, []byte("planted"), 0o600); err == nil {
				t.Fatal("writeNew opened an existing path")
			}
			if read(t, by) != "untouched" {
				t.Fatal("a link was followed")
			}
			if _, err := os.Lstat(filepath.Join(d, "nowhere")); err == nil {
				t.Fatal("a dangling link was followed")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("what was at the path is gone: %v", err)
			}
		})
	}
}

func TestFileMethodsRefuseADirectoryOthersCanWrite(t *testing.T) {
	for _, c := range []struct {
		name string
		call func(h *Host, bad, good string) error
	}{
		{"WriteFile", func(h *Host, bad, _ string) error { return h.WriteFile(filepath.Join(bad, "f"), []byte("x"), 0o644) }},
		{"WriteTemp", func(h *Host, bad, _ string) error { _, err := h.WriteTemp(bad, ".t-", []byte("x"), 0o644); return err }},
		{"CreateFile", func(h *Host, bad, _ string) error { _, err := h.CreateFile(filepath.Join(bad, "f"), 0o600); return err }},
		{"Remove", func(h *Host, bad, _ string) error { return h.Remove(filepath.Join(bad, "keep")) }},
		{"Symlink", func(h *Host, bad, _ string) error { return h.Symlink("/etc", filepath.Join(bad, "l")) }},
		{"Mkdir", func(h *Host, bad, _ string) error { return h.Mkdir(filepath.Join(bad, "d"), 0o700) }},
		{"TryLock", func(h *Host, bad, _ string) error { _, err := h.TryLock(filepath.Join(bad, "lock")); return err }},
		{"Rename into it", func(h *Host, bad, good string) error {
			return h.Rename(filepath.Join(good, "keep"), filepath.Join(bad, "moved"))
		}},
		{"Rename out of it", func(h *Host, bad, good string) error {
			return h.Rename(filepath.Join(bad, "keep"), filepath.Join(good, "moved"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			bad, good := dir(t), dir(t)
			if err := os.Chmod(bad, 0o775); err != nil { //nolint:gosec // G302: the group-writable directory is the fixture
				t.Fatal(err)
			}
			put(t, filepath.Join(bad, "keep"), "k", 0o644)
			put(t, filepath.Join(good, "keep"), "k", 0o644)
			var h Host
			if err := c.call(&h, bad, good); !errors.Is(err, ErrUnsafeDir) {
				t.Fatalf("got %v, want ErrUnsafeDir", err)
			}
			if got := append(names(t, bad), names(t, good)...); len(got) != 2 {
				t.Fatalf("a refused call changed the directories: %q", got)
			}
		})
	}
}

func TestFileMethodsRefuseWhatIsNotACleanAbsolutePathOrASafeTarget(t *testing.T) {
	for _, c := range []struct {
		name string
		call func(h *Host, d, bad string) error
		want error
	}{
		{"WriteFile path", func(h *Host, d, _ string) error { return h.WriteFile(d+"/link/../x", []byte("x"), 0o644) }, ErrBadPath},
		{"Remove path", func(h *Host, _, _ string) error { return h.Remove("keep") }, ErrBadPath},
		{"Rename oldpath", func(h *Host, d, _ string) error { return h.Rename(d+"/a/../keep", d+"/moved") }, ErrBadPath},
		{"Rename newpath", func(h *Host, d, _ string) error { return h.Rename(d+"/keep", d+"//moved") }, ErrBadPath},
		{"Symlink link", func(h *Host, d, _ string) error { return h.Symlink(d+"/keep", d+"/a/../l") }, ErrBadPath},
		{"Symlink target, relative", func(h *Host, d, _ string) error { return h.Symlink("keep", d+"/l") }, ErrBadPath},
		{"Symlink target, writable by others", func(h *Host, d, bad string) error { return h.Symlink(bad+"/t", d+"/l") }, ErrUnsafeDir},
		{"Mkdir path", func(h *Host, d, _ string) error { return h.Mkdir(d+"/a/../d", 0o700) }, ErrBadPath},
		{"TryLock path", func(h *Host, d, _ string) error { _, err := h.TryLock(d + "/a/../lock"); return err }, ErrBadPath},
		{"WriteTemp dir", func(h *Host, d, _ string) error { _, err := h.WriteTemp(d+"/.", ".t-", nil, 0o600); return err }, ErrBadPath},
		{"WriteTemp prefix", func(h *Host, d, _ string) error { _, err := h.WriteTemp(d, "../x/.t-", nil, 0o600); return err }, ErrBadPath},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, bad := dir(t), dir(t)
			if err := os.Chmod(bad, 0o775); err != nil { //nolint:gosec // G302: the group-writable directory is the fixture
				t.Fatal(err)
			}
			put(t, filepath.Join(d, "keep"), "k", 0o644)
			var h Host
			if err := c.call(&h, d, bad); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if got := names(t, d); len(got) != 1 || got[0] != "keep" {
				t.Fatalf("a refused call changed the directory: %q", got)
			}
		})
	}
}

func TestRemoveTakesAFileAndRefusesADirectory(t *testing.T) {
	d := dir(t)
	put(t, filepath.Join(d, "file"), "f", 0o644)
	if err := os.Mkdir(filepath.Join(d, "empty"), 0o755); err != nil { //nolint:gosec // G301: a fixture
		t.Fatal(err)
	}
	var h Host
	if err := h.Remove(filepath.Join(d, "empty")); err == nil {
		t.Error("Remove took a directory")
	}
	if err := h.Remove(filepath.Join(d, "file")); err != nil {
		t.Error(err)
	}
	if err := h.Remove(filepath.Join(d, "file")); !os.IsNotExist(err) {
		t.Errorf("Remove of a missing file = %v, want not-exist", err)
	}
	if got := names(t, d); len(got) != 1 || got[0] != "empty" {
		t.Errorf("directory holds %q", got)
	}
}

func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}
