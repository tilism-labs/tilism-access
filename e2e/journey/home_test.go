package journey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHomeBaseIsTheRuntimeDirectoryElseTheUsersHome(t *testing.T) {
	userHome := func() (string, error) { return "/home/runner", nil }
	for _, c := range []struct{ name, xdg, want string }{
		{"an absolute runtime directory", "/run/user/1000", "/run/user/1000"},
		{"no runtime directory", "", "/home/runner"},
		{"a runtime directory that is not absolute", "run/user", "/home/runner"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := homeBase(func(string) string { return c.xdg }, userHome)
			if err != nil || got != c.want {
				t.Errorf("homeBase = %q, %v, want %q", got, err, c.want)
			}
		})
	}
	noHome := func() (string, error) { return "", errors.New("$HOME is not defined") }
	if got, err := homeBase(func(string) string { return "" }, noHome); err == nil {
		t.Errorf("homeBase with no runtime directory and no home = %q, want an error", got)
	}
}

func TestMakeHomeRefusesADirectoryThatTheVerifierRefuses(t *testing.T) {
	base := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o777); err != nil { //nolint:gosec // G302: the ancestor that the verifier must refuse is one that others can write
		t.Fatal(err)
	}
	_, err := makeHome(t.Context(), base)
	if err == nil || !strings.Contains(err.Error(), base) || !strings.Contains(err.Error(), "bytes") || !strings.Contains(err.Error(), "written by") {
		t.Fatalf("makeHome(%q) = %v, want an error that names the directory, its length and the writable ancestor", base, err)
	}
	if left, _ := os.ReadDir(base); len(left) != 0 {
		t.Errorf("the refused home left %d entries in %s", len(left), base)
	}
}
