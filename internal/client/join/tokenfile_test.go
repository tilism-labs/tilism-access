package join

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func workedToken(t *testing.T) (DeviceToken, string) {
	t.Helper()
	text := strings.Join(workedDeviceToken(), " ")
	tok, err := DecodeDeviceToken(text)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tok.Forget)
	return tok, text
}

// The token file holds the token's 1 line and a newline at mode 0600, and no other name in the directory, because a
// temporary file would hold the secret under a second name.
func TestTokenFileHoldsTheTokenLineAtMode0600(t *testing.T) {
	t.Parallel()
	tok, text := workedToken(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "token-1")
	if err := WriteTokenFile(path, tok); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
	if err != nil || string(got) != text+"\n" {
		t.Errorf("the file holds %d bytes (%v), want the token's line and a newline", len(got), err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode() != 0o600 {
		t.Errorf("the file is %v (%v), want a regular file of mode 0600", fi, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
		t.Errorf("the directory holds %d names (%v), want only the file", len(left), err)
	}
}

func TestTokenFileRefusesAPathThatExistsOrIsALink(t *testing.T) {
	tok, _ := workedToken(t)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string) (path string, unchanged func(t *testing.T))
		is    error
	}{
		{"a file that is there", func(t *testing.T, dir string) (string, func(*testing.T)) {
			path := filepath.Join(dir, "token")
			if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return path, func(t *testing.T) {
				if got, err := os.ReadFile(path); err != nil || string(got) != "old\n" { //nolint:gosec // G304: a file in the test's own temporary directory
					t.Errorf("the file holds %q (%v), want it unchanged", got, err)
				}
			}
		}, fs.ErrExist},
		{"a link to a file that is not there", func(t *testing.T, dir string) (string, func(*testing.T)) {
			target, path := filepath.Join(dir, "target"), filepath.Join(dir, "link")
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			return path, func(t *testing.T) {
				if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the link's target was made: %v", err)
				}
			}
		}, fs.ErrExist},
		{"a path that is not absolute", func(t *testing.T, dir string) (string, func(*testing.T)) {
			t.Chdir(dir)
			return "token", func(t *testing.T) {
				if _, err := os.Lstat(filepath.Join(dir, "token")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("a file was made at the relative path: %v", err)
				}
			}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, unchanged := tc.setup(t, t.TempDir())
			err := WriteTokenFile(path, tok)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("WriteTokenFile = %v, want a refusal that is %v", err, tc.is)
			}
			unchanged(t)
		})
	}
}
