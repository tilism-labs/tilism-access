package rootowned

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestStatfsProblemAllowsOnlyListedLocalTypes(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  int64
		want string
	}{
		{"fuse", 0x65735546, "0x65735546"},
		{"an unknown type", 0x1234abcd, "0x1234abcd"},
		{"erofs, sign-extended", int64(int32(-0x1F0A1E1E)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := statfsProblem(&syscall.Statfs_t{Type: c.typ})
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("statfsProblem(%#x) = %q, want %q", c.typ, got, c.want)
			}
		})
	}
}

func TestReadProblemAcceptsOnlyAPathUnderProcThatIsOnProcfs(t *testing.T) {
	asRoot(t)
	writable := file(t, t.TempDir(), 0o666)
	for _, c := range []struct {
		name   string
		path   string
		procfs bool
		want   string
	}{
		{"a file under /proc on procfs", "/proc/1/stat", true, ""},
		{"a file outside /proc on procfs", writable, true, "world-writable"},
		{"a file under /proc that is not on procfs", "/proc/1/root" + writable, false, "/proc"},
		{"an unclean path under /proc on procfs", "/proc/../etc/passwd", true, "not an absolute, clean path"},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := procFS
			t.Cleanup(func() { procFS = old })
			procFS = func(string) bool { return c.procfs }
			got := ReadProblem(c.path)
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("ReadProblem(%q) = %q, want a refusal that says %q, or none for \"\"", c.path, got, c.want)
			}
		})
	}
}

func TestReadProblemJudgesEveryHopThatIsNotOnProcfs(t *testing.T) {
	asRoot(t)
	for _, c := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"a link in a directory that only root writes", 0o755, ""},
		{"a link in a directory that anyone writes", 0o777, "world-writable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			chmod(t, dir, c.mode)
			if err := os.Symlink("/proc/self", filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
			p := "/proc/self/root" + dir + "/link"
			if got := ReadProblem(p); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("ReadProblem(%q) = %q, want a refusal that says %q, or none for \"\"", p, got, c.want)
			}
		})
	}
}

func TestPlatformProcFSKnowsProcfsAndNoOtherFilesystem(t *testing.T) {
	if !platformProcFS("/proc/self/stat") || platformProcFS(t.TempDir()) {
		t.Fatalf("platformProcFS(/proc/self/stat) = %v and of a directory of the tests = %v, want true and false",
			platformProcFS("/proc/self/stat"), platformProcFS(t.TempDir()))
	}
}
